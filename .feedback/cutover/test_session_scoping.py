"""Offline probes for the T21 session-scoped cutover invariant.

These tests need no RabbitMQ: the routing core is exercised with recording
channel doubles, the full timeline runs against the faithful simulator, and
one probe drives a real ``pika.channel.Channel`` so the serialized method is
the actual ``spec.Basic.Nack`` the library sends.
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pika
from pika import channel as pika_channel
from pika import spec

from engine import CutoverEngine, DrillConfig
from ledger import CompletionLedger
from model import CrossSessionSettlement
from settlement import ConsumerSession
from sim import SimTransport


class FakeChannel:
    """Recording pika-channel stand-in with the settlement surface."""

    def __init__(self, channel_number: int):
        self.channel_number = channel_number
        self.is_open = True
        self.ack_calls: list[tuple[int, bool]] = []
        self.nack_calls: list[tuple[int, bool, bool]] = []
        self.closed = False

    def basic_ack(self, delivery_tag: int, multiple: bool = False) -> None:
        self.ack_calls.append((delivery_tag, multiple))

    def basic_nack(self, delivery_tag: int = 0, multiple: bool = False,
                   requeue: bool = True) -> None:
        self.nack_calls.append((delivery_tag, multiple, requeue))

    def close(self) -> None:
        self.closed = True


def _session(session_id: str, side: str, number: int) -> tuple[ConsumerSession, FakeChannel]:
    channel = FakeChannel(number)
    return ConsumerSession(session_id, side, 1, channel), channel


def _record(session: ConsumerSession, tag: int, batch: int = 4, seq: int = 1,
            business_id: str | None = None):
    return session.register(
        delivery_tag=tag, batch_no=batch, seq=seq, batch_id=f'b{batch:03d}',
        business_id=business_id or f'{session.session_id}:b{batch}-s{seq}',
        payload={}, redelivered=False, attempt=1)


def test_multiple_batch_nack_uses_exact_range_on_own_channel():
    session, channel = _session('exp-old-1', 'old', 11)
    records = [_record(session, tag, seq=i) for i, tag in enumerate(range(25, 33), start=1)]
    frame = session.reject_segment(records, requeue=True)
    assert frame['strategy'] == 'multiple'
    assert frame['delivery_tag'] == 32
    assert frame['affected_tags'] == list(range(25, 33))
    assert channel.nack_calls == [(32, True, True)]
    assert channel.ack_calls == []
    assert session.inflight == 0
    assert session.nack_count == 8


def test_segment_with_unrelated_outstanding_lower_tag_falls_back_to_per_tag():
    session, channel = _session('exp-old-1', 'old', 11)
    bystander = _record(session, 5, batch=1, seq=5)
    segment = [_record(session, 10, batch=4, seq=1),
               _record(session, 11, batch=4, seq=2)]
    frame = session.reject_segment(segment, requeue=True)
    assert frame['strategy'] == 'per-tag-fallback'
    assert channel.nack_calls == [(10, False, True), (11, False, True)]
    assert bystander.delivery_tag in session.outstanding_tags
    assert session.inflight == 1


def test_settlement_never_crosses_sessions():
    old_session, old_channel = _session('exp-old-1', 'old', 1)
    new_session, new_channel = _session('exp-new-1', 'new', 2)
    old_record = _record(old_session, 24)
    with pytest.raises(CrossSessionSettlement):
        new_session.ack(old_record)
    with pytest.raises(CrossSessionSettlement):
        new_session.reject_segment([old_record])
    assert new_channel.ack_calls == []
    assert new_channel.nack_calls == []
    frame = old_session.reject_segment([old_record])
    assert frame['strategy'] == 'multiple'
    assert old_channel.nack_calls == [(24, True, True)]


class NaiveSharedBatchRejector:
    """The buggy design under test: one active channel, business seq as tag."""

    def __init__(self) -> None:
        self.active_channel: FakeChannel | None = None

    def switch_to(self, channel: FakeChannel) -> None:
        self.active_channel = channel

    def reject_batch_by_sequence(self, max_seq: int) -> None:
        # Wrong on two counts: sends through the shared "current" channel and
        # treats the business sequence as a channel-local delivery tag with
        # multiple=True.
        assert self.active_channel is not None
        self.active_channel.basic_nack(max_seq, True, True)


def test_naive_shared_rejector_clobbers_new_same_sequence_batch():
    old_channel = FakeChannel(1)
    new_channel = FakeChannel(2)
    rejector = NaiveSharedBatchRejector()
    rejector.switch_to(old_channel)
    # Old late batch occupies channel-local tags 25..32 (same shape as new).
    rejector.reject_batch_by_sequence(32)
    assert old_channel.nack_calls == [(32, True, True)]
    # Cutover updates the shared handle to the new connection while the old
    # batch failure is still being processed late.
    rejector.switch_to(new_channel)
    rejector.reject_batch_by_sequence(32)
    # The late batch rejection lands on the NEW channel's range and would
    # reject the new healthy tags 25..32; the session-scoped router refuses
    # exactly this routing (see test_settlement_never_crosses_sessions).
    assert new_channel.nack_calls == [(32, True, True)]


class _ConnectionTemplate(pika.connection.Connection):
    callbacks = None
    _adapter_connect_stream = pika.connection.Connection._adapter_connect_stream
    _adapter_disconnect_stream = pika.connection.Connection._adapter_disconnect_stream
    _adapter_emit_data = pika.connection.Connection._adapter_emit_data
    _adapter_call_later = pika.connection.Connection._adapter_call_later
    _adapter_remove_timeout = pika.connection.Connection._adapter_remove_timeout
    _adapter_add_callback_threadsafe = (
        pika.connection.Connection._adapter_add_callback_threadsafe)


def test_real_pika_channel_receives_scoped_nack_frame():
    with mock.patch('pika.connection.Connection', autospec=_ConnectionTemplate) as conn_cls:
        connection = conn_cls()
        connection.accept_consumer_cancel_ok = False
        channel = pika_channel.Channel(connection, 7, lambda _ch: None)
        channel._state = pika_channel.Channel.OPEN
        session = ConsumerSession('exp-old-1', 'old', 1, channel)
        record = session.register(
            delivery_tag=18, batch_no=4, seq=8, batch_id='b004',
            business_id='exp:old:b004-s008', payload={},
            redelivered=False, attempt=1)
        session.reject_segment([record], requeue=True)
        expected = spec.Basic.Nack(18, True, True)
        connection._send_method.assert_called_once_with(7, expected, None)
        marshaled = pika.frame.Method(7, expected).marshal()
        count, decoded = pika.frame.decode_frame(marshaled)
        assert count == len(marshaled)
        assert decoded.method.delivery_tag == 18
        assert decoded.method.multiple is True
        assert decoded.method.requeue is True


def test_sim_engine_full_timeline_passes_all_gates(tmp_path):
    ledger = CompletionLedger(tmp_path / 'ledger.db')
    config = DrillConfig(experiment='pytest-t21', transport='sim',
                         workdir=str(tmp_path), fast=True)
    engine = CutoverEngine(config, SimTransport(), ledger)
    report = asyncio.run(engine.run())
    ledger.close()

    verification = report['verification']
    assert verification['passed'], json.dumps(verification['checks'], ensure_ascii=False, indent=2)
    facts = report['facts']
    injected = [[3, i] for i in range(1, 7)]
    assert facts['old_retry_keys'] == injected
    assert facts['old_nacked_first_keys'] == injected
    assert facts['new_nacked_keys'] == []
    assert facts['new_retry_keys'] == []
    assert facts['new_session_nack_count'] == 0
    assert facts['routing_violations'] == []
    assert facts['old_completion_count'] == 24
    assert facts['new_completion_count'] == 24
    assert report['idle']['recovery_seconds'] <= 1.0
    old_frame = facts['old_multiple_frames'][0]
    assert old_frame['channel_number'] == facts['old_channel_number']
    assert old_frame['affected_tags'] == [13, 14, 15, 16, 17, 18]
    assert report['timeline']['old_segment_nack_at'] > \
        report['timeline']['new_fail_batch_last_ack_at']


def test_cli_sim_entrypoint_writes_passing_report(tmp_path, monkeypatch):
    from cli import main
    report_path = tmp_path / 'report.json'
    workdir = tmp_path / 'run'
    exit_code = main(['--transport', 'sim', '--fast', '--experiment', 'pytest-cli',
                      '--workdir', str(workdir), '--report', str(report_path)])
    assert exit_code == 0
    report = json.loads(report_path.read_text(encoding='utf-8'))
    assert report['verification']['passed'] is True
    assert (workdir / 'events.jsonl').exists()
