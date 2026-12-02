"""Chain diagnostics regression for the python-socks v2 sync/asyncio paths.

The two-hop chain is built with ``Proxy(..., forward=first_hop)``.  The
tests drive the real library connect paths against the recording
in-memory SOCKS5 layers in :mod:`tests.chain_diag_memory`, so they can
interleave connections at the exact post-handoff / pre-negotiation
point and verify:

* which protocol entry points were really invoked and with which hop
  targets;
* how many times every recording stream/handle was closed and by which
  owner;
* which diagnostic receipt each connect call produced;
* that phases which never started (e.g. the second hop after a first-hop
  failure) are absent from the receipt even when the final exception
  type matches a later rejection.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from python_socks import (
    ProxyConnectionError,
    ProxyError,
    ProxyTimeoutError,
)
from python_socks._protocols.errors import ReplyError
from python_socks._types import ProxyType
from python_socks.async_.asyncio.v2 import (
    ChainDiagnostics as AsyncChainDiagnostics,
)
from python_socks.async_.asyncio.v2 import (
    ChainOutcome as AsyncChainOutcome,
)
from python_socks.async_.asyncio.v2 import (
    HopLabel as AsyncHopLabel,
)
from python_socks.async_.asyncio.v2 import Proxy as AsyncioProxy
from python_socks.sync.v2 import ChainDiagnostics, ChainOutcome, HopLabel, Proxy
from tests.chain_diag_memory import (
    MEM_HOP1_HOST,
    MEM_HOP2_HOST,
    MEM_HOP2_PORT,
    MEM_TARGET_HOST,
    MEM_TARGET_PORT,
    AsyncHop2Script,
    AsyncMemoryChain,
    SyncHop2Script,
    SyncMemoryChain,
)


def build_sync_chain() -> tuple[Proxy, Proxy]:
    first_hop = Proxy(
        ProxyType.SOCKS5,
        MEM_HOP1_HOST,
        1001,
        rdns=True,
    )
    second_hop = Proxy(
        ProxyType.SOCKS5,
        MEM_HOP2_HOST,
        MEM_HOP2_PORT,
        rdns=True,
        forward=first_hop,
    )
    return first_hop, second_hop


def build_async_chain() -> tuple[AsyncioProxy, AsyncioProxy]:
    first_hop = AsyncioProxy(
        ProxyType.SOCKS5,
        MEM_HOP1_HOST,
        1001,
        rdns=True,
    )
    second_hop = AsyncioProxy(
        ProxyType.SOCKS5,
        MEM_HOP2_HOST,
        MEM_HOP2_PORT,
        rdns=True,
        forward=first_hop,
    )
    return first_hop, second_hop


def install_sync_connector_spy(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    from python_socks._connectors.socks5_sync import Socks5SyncConnector

    original_connect = Socks5SyncConnector.connect
    entries: list[dict[str, Any]] = []

    def spy_connect(
        self: Socks5SyncConnector,
        stream: Any,
        host: str,
        port: int,
    ) -> Any:
        entries.append({"stream_id": id(stream), "host": host, "port": port})
        return original_connect(self, stream, host, port)

    monkeypatch.setattr(Socks5SyncConnector, "connect", spy_connect)
    return entries


def install_async_connector_spy(
    monkeypatch: pytest.MonkeyPatch,
) -> list[dict[str, Any]]:
    from python_socks._connectors.socks5_async import Socks5AsyncConnector

    original_connect = Socks5AsyncConnector.connect
    entries: list[dict[str, Any]] = []

    async def spy_connect(
        self: Socks5AsyncConnector,
        stream: Any,
        host: str,
        port: int,
    ) -> Any:
        entries.append({"stream_id": id(stream), "host": host, "port": port})
        return await original_connect(self, stream, host, port)

    monkeypatch.setattr(Socks5AsyncConnector, "connect", spy_connect)
    return entries


def assert_all_handles_closed_once(harness: SyncMemoryChain | AsyncMemoryChain) -> None:
    for handle in harness.handles:
        assert (
            handle.close_count == 1
        ), f"handle {handle.name!r} closed {handle.close_count} times"


def test_sync_rejection_after_first_hop_handoff(  # noqa: PLR0915
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.add_hop2_script(SyncHop2Script(name="hop2-reject", outcome="reject"))
    harness.install(monkeypatch)
    entries = install_sync_connector_spy(monkeypatch)
    _first, second = build_sync_chain()

    diagnostics = ChainDiagnostics()
    with pytest.raises(ProxyError) as exc_info:
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diagnostics,
        )

    harness.join_workers()
    receipt = diagnostics.receipt
    assert receipt is not None
    assert receipt.outcome is ChainOutcome.REJECTED

    assert [hop.label for hop in receipt.hops] == [HopLabel.FIRST, HopLabel.SECOND]
    hop1 = receipt.hop(HopLabel.FIRST)
    hop2 = receipt.hop(HopLabel.SECOND)
    assert hop1 is not None and hop2 is not None

    client_stream = harness.client_streams[0]
    assert hop1.status.value == "completed"
    assert [phase.phase.value for phase in hop1.phases] == ["connect", "negotiate"]
    assert all(phase.status.value == "completed" for phase in hop1.phases)
    assert hop1.stream_id == id(client_stream)

    assert len(receipt.handoffs) == 1
    handoff = receipt.handoffs[0]
    assert handoff.source is HopLabel.FIRST
    assert handoff.target is HopLabel.SECOND
    assert handoff.stream_id == id(client_stream)
    assert hop2.handoff_received is True
    assert hop2.stream_id == id(client_stream)

    assert hop2.status.value == "failed"
    assert [phase.phase.value for phase in hop2.phases] == ["negotiate"]
    failed_phase = hop2.phases[-1]
    assert failed_phase.status.value == "failed"
    assert failed_phase.error_code == 5
    assert hop2.failure_kind == "rejected"
    assert hop2.failure_phase is not None and hop2.failure_phase.value == "negotiate"
    assert hop2.closed is True
    assert hop2.close_owner is HopLabel.SECOND

    # The original exception and its cause are preserved on the receipt.
    assert receipt.error is exc_info.value
    assert isinstance(receipt.cause, ReplyError)
    assert receipt.cause.error_code == 5
    assert isinstance(exc_info.value.__cause__, ReplyError)
    assert exc_info.value.__cause__.error_code == 5

    # The safe receipt only exposes the allow-listed vocabulary and no
    # proxy/target configuration strings.
    receipt_dict = receipt.to_dict()
    assert receipt_dict["outcome"] == "rejected"
    serialized = json.dumps(receipt_dict)
    assert "mem-hop" not in serialized
    assert "target.example" not in serialized
    assert set(receipt_dict.keys()) == {"outcome", "hops", "handoffs", "error", "cause"}

    # The library owned the handed stream after the handoff and closed it
    # exactly once; the underlying handle is closed exactly once too.
    assert client_stream.close_calls == 1
    assert client_stream.handle.close_count == 1
    assert_all_handles_closed_once(harness)

    # Both real protocol entries ran, over the same handed stream, with
    # the expected nested destinations.
    assert [entry["host"] for entry in entries] == [MEM_HOP2_HOST, MEM_TARGET_HOST]
    assert [entry["port"] for entry in entries] == [MEM_HOP2_PORT, MEM_TARGET_PORT]
    assert all(entry["stream_id"] == id(client_stream) for entry in entries)


def test_sync_first_hop_rejection_control_marks_second_hop_not_started(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.hop1_mode = "reject"
    harness.install(monkeypatch)
    entries = install_sync_connector_spy(monkeypatch)
    _first, second = build_sync_chain()

    diagnostics = ChainDiagnostics()
    with pytest.raises(ProxyError) as exc_info:
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diagnostics,
        )

    harness.join_workers()
    receipt = diagnostics.receipt
    assert receipt is not None
    # Same final exception family as the second-hop rejection above, but
    # the state records a first-hop failure with no handoff.
    assert isinstance(exc_info.value, ProxyError)
    assert isinstance(exc_info.value.__cause__, ReplyError)
    assert exc_info.value.__cause__.error_code == 5
    assert receipt.outcome is ChainOutcome.PRIOR_HOP_FAILED

    hop1 = receipt.hop(HopLabel.FIRST)
    hop2 = receipt.hop(HopLabel.SECOND)
    assert hop1 is not None and hop2 is not None

    assert hop1.status.value == "failed"
    assert [phase.phase.value for phase in hop1.phases] == ["connect", "negotiate"]
    assert hop1.phases[-1].status.value == "failed"
    assert hop1.phases[-1].error_code == 5
    assert hop1.failure_kind == "rejected"
    assert hop1.closed is True
    assert hop1.close_owner is HopLabel.FIRST
    assert hop1.stream_id is not None

    # The second hop never started: no phase records, no handoff, no close.
    assert hop2.status.value == "not_started"
    assert hop2.phases == []
    assert hop2.handoff_received is False
    assert hop2.closed is False
    assert hop2.close_owner is None
    assert receipt.handoffs == ()

    assert receipt.error is exc_info.value
    assert isinstance(receipt.cause, ReplyError)

    # Only the first-hop protocol entry was really called.
    assert len(entries) == 1
    assert entries[0]["host"] == MEM_HOP2_HOST
    assert entries[0]["port"] == MEM_HOP2_PORT

    client_stream = harness.client_streams[0]
    assert entries[0]["stream_id"] == id(client_stream)
    assert client_stream.close_calls == 1
    assert client_stream.handle.close_count == 1
    assert_all_handles_closed_once(harness)


def test_sync_first_hop_tcp_failure_has_no_protocol_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.fail_next_connect = True
    harness.install(monkeypatch)
    entries = install_sync_connector_spy(monkeypatch)
    _first, second = build_sync_chain()

    diagnostics = ChainDiagnostics()
    with pytest.raises(ProxyConnectionError) as exc_info:
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diagnostics,
        )
    assert isinstance(exc_info.value.__cause__, OSError)
    assert exc_info.value.__cause__.errno == 111

    receipt = diagnostics.receipt
    assert receipt is not None
    assert receipt.outcome is ChainOutcome.PRIOR_HOP_FAILED
    hop1 = receipt.hop(HopLabel.FIRST)
    hop2 = receipt.hop(HopLabel.SECOND)
    assert hop1 is not None and hop2 is not None
    assert [phase.phase.value for phase in hop1.phases] == ["connect"]
    assert hop1.phases[0].status.value == "failed"
    assert hop1.failure_kind == "connect_error"
    assert hop2.phases == []
    assert entries == []
    assert harness.client_streams == []
    assert harness.connect_attempts == [(MEM_HOP1_HOST, 1001)]


def test_sync_retry_with_same_config_succeeds_after_second_hop_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.add_hop2_script(
        SyncHop2Script(name="first-attempt-reject", outcome="reject")
    )
    harness.add_hop2_script(SyncHop2Script(name="retry-echo", outcome="echo"))
    harness.install(monkeypatch)
    entries = install_sync_connector_spy(monkeypatch)
    _first, second = build_sync_chain()

    first_diagnostics = ChainDiagnostics()
    with pytest.raises(ProxyError):
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=first_diagnostics,
        )
    harness.join_workers()
    first_receipt = first_diagnostics.receipt
    assert first_receipt is not None
    assert first_receipt.outcome is ChainOutcome.REJECTED
    rejected_stream = harness.client_streams[0]
    assert rejected_stream.close_calls == 1

    # Retry with the identical proxy configuration and a fresh receipt.
    retry_diagnostics = ChainDiagnostics()
    stream = second.connect(
        MEM_TARGET_HOST,
        MEM_TARGET_PORT,
        timeout=10,
        diagnostics=retry_diagnostics,
    )
    retry_receipt = retry_diagnostics.receipt
    assert retry_receipt is not None
    assert retry_receipt.outcome is ChainOutcome.COMPLETED
    assert retry_receipt.error is None
    assert [hop.status.value for hop in retry_receipt.hops] == ["completed", "completed"]
    retry_hop2 = retry_receipt.hop(HopLabel.SECOND)
    assert retry_hop2 is not None
    assert [phase.phase.value for phase in retry_hop2.phases] == ["negotiate"]
    assert retry_hop2.closed is False
    assert len(retry_receipt.handoffs) == 1

    # The completed chain really carries bytes through both memory layers.
    stream.write(b"ping")
    assert stream.read(16) == b"ping"

    # The caller owns the completed stream and closes it once.
    stream.close()
    retry_stream = harness.client_streams[1]
    assert stream is retry_stream
    assert retry_stream is not rejected_stream
    assert retry_stream.close_calls == 1
    assert retry_stream.handle.close_count == 1
    assert rejected_stream.handle.close_count == 1

    harness.join_workers()
    assert_all_handles_closed_once(harness)

    # Two attempts x two protocol entries; targets repeat with config.
    assert [entry["host"] for entry in entries] == [
        MEM_HOP2_HOST,
        MEM_TARGET_HOST,
        MEM_HOP2_HOST,
        MEM_TARGET_HOST,
    ]
    assert [entry["stream_id"] for entry in entries][:2] == [
        id(rejected_stream),
        id(rejected_stream),
    ]
    assert [entry["stream_id"] for entry in entries][2:] == [
        id(retry_stream),
        id(retry_stream),
    ]

    # Each call got its own distinct diagnostic.
    assert first_receipt is not retry_receipt
    assert first_diagnostics.receipt is first_receipt
    assert retry_diagnostics.receipt is retry_receipt


def test_sync_without_diagnostics_keeps_default_behavior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.add_hop2_script(SyncHop2Script(name="echo", outcome="echo"))
    harness.install(monkeypatch)
    _first, second = build_sync_chain()

    stream = second.connect(MEM_TARGET_HOST, MEM_TARGET_PORT, timeout=10)
    try:
        stream.write(b"hello")
        assert stream.read(16) == b"hello"
    finally:
        stream.close()
    harness.join_workers()
    assert harness.client_streams[0].close_calls == 1
    assert_all_handles_closed_once(harness)


@pytest.mark.asyncio
async def test_asyncio_without_diagnostics_keeps_default_behavior(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = AsyncMemoryChain()
    harness.add_script(AsyncHop2Script(name="echo", outcome="echo"))
    harness.install(monkeypatch)
    _first, second = build_async_chain()

    stream = await second.connect(MEM_TARGET_HOST, MEM_TARGET_PORT, timeout=10)
    try:
        await stream.write(b"hello-async")
        assert await stream.read(16) == b"hello-async"
    finally:
        await stream.close()

    await harness.aclose()
    assert harness.client_streams[0].close_calls == 1
    assert_all_handles_closed_once(harness)


@pytest.mark.asyncio
async def test_asyncio_interleaved_rejection_cancellation_and_retry(  # noqa: PLR0915
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = AsyncMemoryChain()
    harness.install(monkeypatch)
    entries = install_async_connector_spy(monkeypatch)

    script_reject = AsyncHop2Script(
        name="interleaved-reject",
        outcome="gate_reject",
        reject_code=5,
        gate=asyncio.Event(),
    )
    script_cancel = AsyncHop2Script(name="interleaved-cancel", outcome="park")
    script_retry = AsyncHop2Script(name="retry-success-echo", outcome="echo")
    harness.add_script(script_reject)
    harness.add_script(script_cancel)
    harness.add_script(script_retry)

    _first, second = build_async_chain()

    diag_reject = AsyncChainDiagnostics()
    diag_cancel = AsyncChainDiagnostics()
    diag_retry = AsyncChainDiagnostics()

    task_reject = asyncio.create_task(
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diag_reject,
        )
    )
    await asyncio.wait_for(script_reject.reached.wait(), timeout=5)

    task_cancel = asyncio.create_task(
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diag_cancel,
        )
    )
    await asyncio.wait_for(script_cancel.reached.wait(), timeout=5)

    # Both connections are interleaved at the same point: first hop has
    # handed its stream over and the second hop awaits its reply.
    assert len(harness.client_streams) == 2
    reject_stream = harness.client_streams[0]
    cancel_stream = harness.client_streams[1]
    assert reject_stream.close_calls == 0
    assert cancel_stream.close_calls == 0

    # Connection A: the second hop receives a normal rejection.
    assert script_reject.gate is not None
    script_reject.gate.set()
    with pytest.raises(ProxyError) as reject_exc:
        await asyncio.wait_for(task_reject, timeout=10)

    reject_receipt = diag_reject.receipt
    assert reject_receipt is not None
    assert reject_receipt.outcome is AsyncChainOutcome.REJECTED
    assert isinstance(reject_exc.value.__cause__, ReplyError)
    assert reject_exc.value.__cause__.error_code == 5
    assert reject_receipt.error is reject_exc.value
    assert isinstance(reject_receipt.cause, ReplyError)

    reject_hop2 = reject_receipt.hop(AsyncHopLabel.SECOND)
    reject_hop1 = reject_receipt.hop(AsyncHopLabel.FIRST)
    assert reject_hop2 is not None and reject_hop1 is not None
    assert reject_hop1.status.value == "completed"
    assert reject_hop2.status.value == "failed"
    assert reject_hop2.failure_kind == "rejected"
    assert reject_hop2.phases[-1].phase.value == "negotiate"
    assert reject_hop2.phases[-1].status.value == "failed"
    assert reject_hop2.phases[-1].error_code == 5
    assert reject_hop2.close_owner is AsyncHopLabel.SECOND
    assert reject_receipt.handoffs[0].stream_id == id(reject_stream)
    assert reject_stream.close_calls == 1
    assert reject_stream.handle.close_count == 1

    # Connection B: actively cancelled at the identical negotiation point.
    task_cancel.cancel()
    with pytest.raises(asyncio.CancelledError) as cancel_exc:
        await asyncio.wait_for(task_cancel, timeout=10)

    cancel_receipt = diag_cancel.receipt
    assert cancel_receipt is not None
    assert cancel_receipt.outcome is AsyncChainOutcome.CANCELLED
    assert isinstance(cancel_receipt.error, asyncio.CancelledError)
    assert cancel_receipt.cause is None

    cancel_hop1 = cancel_receipt.hop(AsyncHopLabel.FIRST)
    cancel_hop2 = cancel_receipt.hop(AsyncHopLabel.SECOND)
    assert cancel_hop1 is not None and cancel_hop2 is not None
    assert cancel_hop1.status.value == "completed"
    assert cancel_hop1.handoff_received is False  # record lives on hop2
    assert cancel_hop2.handoff_received is True
    assert cancel_hop2.status.value == "failed"
    assert cancel_hop2.failure_kind == "cancelled"
    assert cancel_hop2.failure_phase is not None
    assert cancel_hop2.failure_phase.value == "negotiate"
    assert [phase.phase.value for phase in cancel_hop2.phases] == ["negotiate"]
    assert cancel_hop2.phases[-1].status.value == "failed"
    assert cancel_hop2.close_owner is AsyncHopLabel.SECOND
    assert cancel_receipt.handoffs[0].source is AsyncHopLabel.FIRST
    assert cancel_receipt.handoffs[0].target is AsyncHopLabel.SECOND
    assert cancel_receipt.handoffs[0].stream_id == id(cancel_stream)
    assert cancel_stream.close_calls == 1
    assert cancel_stream.handle.close_count == 1
    assert cancel_exc.value is not None

    # Retry B with the same configuration; the next scripted session wins.
    retry_stream = await asyncio.wait_for(
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diag_retry,
        ),
        timeout=10,
    )
    retry_receipt = diag_retry.receipt
    assert retry_receipt is not None
    assert retry_receipt.outcome is AsyncChainOutcome.COMPLETED
    assert retry_receipt.error is None
    assert [hop.status.value for hop in retry_receipt.hops] == ["completed", "completed"]
    retry_hop2 = retry_receipt.hop(AsyncHopLabel.SECOND)
    assert retry_hop2 is not None
    assert retry_hop2.closed is False

    await retry_stream.write(b"ping-async")
    assert await retry_stream.read(16) == b"ping-async"
    await retry_stream.close()
    retry_recording = harness.client_streams[2]
    assert retry_stream is retry_recording
    assert retry_recording.close_calls == 1
    assert retry_recording.handle.close_count == 1

    # Every protocol entry across the interleaved attempts really ran.
    assert len(entries) == 6
    assert [entry["host"] for entry in entries] == [
        MEM_HOP2_HOST,
        MEM_TARGET_HOST,
        MEM_HOP2_HOST,
        MEM_TARGET_HOST,
        MEM_HOP2_HOST,
        MEM_TARGET_HOST,
    ]
    assert [entry["stream_id"] for entry in entries][0:2] == [
        id(reject_stream),
        id(reject_stream),
    ]
    assert [entry["stream_id"] for entry in entries][2:4] == [
        id(cancel_stream),
        id(cancel_stream),
    ]
    assert [entry["stream_id"] for entry in entries][4:6] == [
        id(retry_stream),
        id(retry_stream),
    ]

    # Each call received its own diagnostic classification.
    assert [
        receipt.outcome for receipt in (reject_receipt, cancel_receipt, retry_receipt)
    ] == [
        AsyncChainOutcome.REJECTED,
        AsyncChainOutcome.CANCELLED,
        AsyncChainOutcome.COMPLETED,
    ]

    await harness.aclose()
    assert_all_handles_closed_once(harness)


@pytest.mark.asyncio
async def test_asyncio_first_hop_failure_control_records_no_second_hop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = AsyncMemoryChain()
    harness.hop1_mode = "reject"
    harness.install(monkeypatch)
    entries = install_async_connector_spy(monkeypatch)
    _first, second = build_async_chain()

    diagnostics = AsyncChainDiagnostics()
    with pytest.raises(ProxyError) as exc_info:
        await second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=10,
            diagnostics=diagnostics,
        )

    receipt = diagnostics.receipt
    assert receipt is not None
    assert receipt.outcome is AsyncChainOutcome.PRIOR_HOP_FAILED
    assert isinstance(exc_info.value.__cause__, ReplyError)
    assert exc_info.value.__cause__.error_code == 5

    hop1 = receipt.hop(AsyncHopLabel.FIRST)
    hop2 = receipt.hop(AsyncHopLabel.SECOND)
    assert hop1 is not None and hop2 is not None
    assert hop1.status.value == "failed"
    assert hop1.failure_kind == "rejected"
    assert hop1.close_owner is AsyncHopLabel.FIRST
    assert hop2.status.value == "not_started"
    assert hop2.phases == []
    assert receipt.handoffs == ()

    assert len(entries) == 1
    assert entries[0]["host"] == MEM_HOP2_HOST
    assert harness.client_streams[0].close_calls == 1
    assert harness.client_streams[0].handle.close_count == 1

    await harness.aclose()
    assert_all_handles_closed_once(harness)


def test_sync_timeout_after_handoff_closes_stream_by_current_owner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = SyncMemoryChain()
    harness.add_hop2_script(SyncHop2Script(name="park", outcome="park"))
    harness.install(monkeypatch)
    _first, second = build_sync_chain()

    diagnostics = ChainDiagnostics()
    with pytest.raises(ProxyTimeoutError):
        second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=1.0,
            diagnostics=diagnostics,
        )

    receipt = diagnostics.receipt
    assert receipt is not None
    assert receipt.outcome is ChainOutcome.FAILED
    hop2 = receipt.hop(HopLabel.SECOND)
    assert hop2 is not None
    assert hop2.status.value == "failed"
    assert [phase.phase.value for phase in hop2.phases] == ["negotiate"]
    assert hop2.phases[-1].status.value == "failed"
    assert hop2.failure_kind == "timeout"
    assert hop2.closed is True
    assert hop2.close_owner is HopLabel.SECOND

    client_stream = harness.client_streams[0]
    assert client_stream.close_calls == 1
    assert client_stream.handle.close_count == 1
    harness.join_workers(timeout=1)


@pytest.mark.asyncio
async def test_asyncio_timeout_after_handoff_is_not_cancelled_diagnostic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    harness = AsyncMemoryChain()
    harness.add_script(AsyncHop2Script(name="park", outcome="park"))
    harness.install(monkeypatch)
    _first, second = build_async_chain()

    diagnostics = AsyncChainDiagnostics()
    with pytest.raises(ProxyTimeoutError):
        await second.connect(
            MEM_TARGET_HOST,
            MEM_TARGET_PORT,
            timeout=1.0,
            diagnostics=diagnostics,
        )

    receipt = diagnostics.receipt
    assert receipt is not None
    # A deadline expiry is a timeout failure, not an active cancellation,
    # even though the timeout machinery cancels the in-flight read.
    assert receipt.outcome is AsyncChainOutcome.FAILED
    assert isinstance(receipt.error, ProxyTimeoutError)
    hop2 = receipt.hop(AsyncHopLabel.SECOND)
    assert hop2 is not None
    assert hop2.status.value == "failed"
    assert [phase.phase.value for phase in hop2.phases] == ["negotiate"]
    assert hop2.phases[-1].status.value == "failed"
    assert hop2.closed is True
    assert hop2.close_owner is AsyncHopLabel.SECOND

    client_stream = harness.client_streams[0]
    assert client_stream.close_calls == 1
    assert client_stream.handle.close_count == 1

    await harness.aclose()
