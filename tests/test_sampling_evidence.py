"""
Tests for the optional sampling evidence credential machinery and the
controlled decision -> rule-state -> emitter-delivery scenario.

The end-to-end scenario script under ``scenarios/sampling_evidence/`` is
loaded as a module so the same deterministic story that produces the
committed ``evidence/`` artifacts is verified in CI.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from aws_xray_sdk.core import (
    AWSXRayRecorder,
    EvidenceLedger,
    EvidenceEmitter,
    MemoryTransport,
)
from aws_xray_sdk.core.models.segment import Segment
from aws_xray_sdk.core.sampling.sampler import DefaultSampler

REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIO_PATH = (REPO_ROOT / 'scenarios' / 'sampling_evidence'
                 / 'run_evidence_scenario.py')


def _load_scenario_module():
    spec = importlib.util.spec_from_file_location(
        'evidence_scenario_lab', SCENARIO_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


scenario = _load_scenario_module()


# ---------------------------------------------------------------------------
# End-to-end controlled scenario
# ---------------------------------------------------------------------------

def test_full_scenario_writes_two_evidence_streams_and_reconciles(tmp_path):
    result = scenario.run_scenario(output_dir=tmp_path)

    sampling_path = tmp_path / 'sampling_evidence.jsonl'
    send_path = tmp_path / 'send_evidence.jsonl'
    recon_path = tmp_path / 'reconciliation.json'
    report_path = tmp_path / 'scenario_report.md'
    assert sampling_path.exists() and send_path.exists()
    assert recon_path.exists() and report_path.exists()

    sampling_rows = [json.loads(line)
                     for line in sampling_path.read_text(encoding='utf-8').splitlines()]
    send_rows = [json.loads(line)
                for line in send_path.read_text(encoding='utf-8').splitlines()]
    reconciliation = json.loads(recon_path.read_text(encoding='utf-8'))

    assert len(sampling_rows) == 15
    assert len(send_rows) == 11
    assert reconciliation['counts'] == {
        'credentials': 15,
        'sampling_records': 15,
        'send_records': 11,
        'sent_fragments': 10,
        'not_sampled': 4,
        'sampled_sent': 10,
        'sampled_not_sent': 1,
        'sampled_pending': 0,
    }

    by_request = {row['request_id']: row for row in reconciliation['rows']}
    assert by_request['R02']['outcome'] == 'not_sampled'
    assert by_request['R07']['outcome'] == 'not_sampled'
    assert by_request['R12']['outcome'] == 'not_sampled'
    assert by_request['R15']['outcome'] == 'not_sampled'
    assert by_request['R08']['outcome'] == 'sampled_not_sent'
    assert by_request['R08']['delivery_statuses'] == ['dropped']
    assert by_request['R01']['outcome'] == 'sampled_sent'
    assert by_request['R10']['outcome'] == 'sampled_sent'

    # Every internal self-check of the scenario passed (run_scenario raises
    # otherwise); assert the check list explicitly for a readable failure.
    assert all(check['ok'] for check in result.checks), [
        check for check in result.checks if not check['ok']]


def test_same_rule_name_and_same_decision_keep_distinct_causes(tmp_path):
    result = scenario.run_scenario(output_dir=tmp_path)
    ledger = result.ledger

    sampling_by_request = {
        row['request_id']: row for row in ledger.sampling_records()
    }

    # Two catalog generations both define a rule named ``checkout`` but the
    # fingerprints/priorities differ and every request has its own identity.
    gen1 = [sampling_by_request['R01'], sampling_by_request['R03']]
    gen2 = [sampling_by_request['R10'], sampling_by_request['R11']]
    assert all(row['decision']['matched_rule']['name'] == 'checkout'
               for row in gen1 + gen2)
    assert {row['decision']['matched_rule']['priority'] for row in gen1} == {10}
    assert {row['decision']['matched_rule']['priority'] for row in gen2} == {5}
    assert len({row['credential_id'] for row in gen1 + gen2}) == 4
    assert len({row['segment']['segment_id'] for row in gen1 + gen2}) == 4
    assert len({row['segment']['trace_id'] for row in gen1 + gen2}) == 4

    # Identical adopted decisions still map to distinct credentials/segments.
    rows = {r['request_id']: r for r in ledger.reconcile()}
    for first, second in [('R01', 'R03'), ('R04', 'R05'), ('R10', 'R11')]:
        assert rows[first]['credential_id'] != rows[second]['credential_id']
        assert rows[first]['segment']['segment_id'] != rows[second]['segment']['segment_id']

    # Expiry phase is observed by the cache snapshot and drives local fallback.
    expired = [sampling_by_request[rid] for rid in ('R04', 'R05', 'R06', 'R07')]
    assert all(row['decision']['rule_state']['status'] == 'expired'
               for row in expired)
    assert all(row['decision']['decision_source'] == 'local_fallback'
               for row in expired)
    assert sampling_by_request['R04']['decision']['fallback_reason'] == \
        'remote_rules_expired'


def test_evidence_streams_join_by_credential_and_embed_real_fragments(tmp_path):
    result = scenario.run_scenario(output_dir=tmp_path)
    ledger = result.ledger

    for delivery in ledger.send_records():
        if delivery['status'] != 'sent':
            continue
        sampling = next(row for row in ledger.sampling_records()
                        if row['credential_id'] == delivery['credential_id'])
        payload = delivery['payload']
        assert payload['id'] == delivery['segment']['segment_id']
        assert payload['trace_id'] == delivery['segment']['trace_id']
        assert payload['id'] == sampling['segment']['segment_id']
        # The correlation token is stripped from the wire document.
        assert '_evidence_credential_id' not in payload

    # The dropped request still produced a delivery record with a digest of
    # the withheld fragment, but no document was captured by the transport.
    dropped = [d for d in ledger.send_records() if d['status'] == 'dropped']
    assert len(dropped) == 1
    assert dropped[0]['request_id'] == 'R08'
    assert dropped[0]['payload'] is None
    assert dropped[0]['payload_sha256']
    assert len(result.lab.transport.messages) == 10


# ---------------------------------------------------------------------------
# Recorder integration with the optional ledger
# ---------------------------------------------------------------------------

class _FixedRuleSampler(DefaultSampler):
    """Deterministic centralized-style sampler without poller threads."""

    def start(self):
        pass

    def should_trace(self, sampling_req=None):
        return 'fixed-rule'


class _DeclineSampler(DefaultSampler):
    def start(self):
        pass

    def should_trace(self, sampling_req=None):
        return False


def _recorder_with_evidence(ledger, transport, sampler):
    emitter = EvidenceEmitter(ledger, transport)
    recorder = AWSXRayRecorder()
    recorder.configure(
        sampling=True, service='evidence-svc',
        sampler=sampler, emitter=emitter, evidence=ledger,
    )
    recorder.service = 'evidence-svc'
    return recorder, emitter


def test_recorder_auto_credential_links_decision_to_sent_fragment():
    ledger = EvidenceLedger()
    transport = MemoryTransport()
    recorder, emitter = _recorder_with_evidence(
        ledger, transport, _FixedRuleSampler())

    segment = recorder.begin_segment('evidence-svc')
    assert segment.sampled is True
    recorder.end_segment()

    rows = ledger.reconcile()
    assert len(rows) == 1
    assert rows[0]['outcome'] == 'sampled_sent'
    assert rows[0]['adopted_rule_name'] == 'fixed-rule'

    assert len(transport.messages) == 1
    document = json.loads(transport.messages[0])
    assert document['name'] == 'evidence-svc'
    assert document['aws']['xray']['sampling_rule_name'] == 'fixed-rule'
    assert '_evidence_credential_id' not in document

    send_records = ledger.send_records()
    assert len(send_records) == 1
    assert send_records[0]['status'] == 'sent'
    assert send_records[0]['credential_id'] == rows[0]['credential_id']
    assert send_records[0]['payload']['id'] == document['id']
    assert getattr(segment, '_evidence_credential_id') == rows[0]['credential_id']


def test_not_sampled_segment_never_reaches_emitter():
    ledger = EvidenceLedger()
    transport = MemoryTransport()
    recorder, _emitter = _recorder_with_evidence(
        ledger, transport, _DeclineSampler())

    segment = recorder.begin_segment('evidence-svc')
    assert segment.sampled is False
    recorder.end_segment()

    rows = ledger.reconcile()
    assert len(rows) == 1
    assert rows[0]['outcome'] == 'not_sampled'
    assert transport.messages == []
    assert ledger.send_records() == []


def test_sampled_but_transport_error_is_recorded_as_not_sent():
    ledger = EvidenceLedger()
    transport = MemoryTransport(mode='error')
    recorder, _emitter = _recorder_with_evidence(
        ledger, transport, _FixedRuleSampler())

    # The evidence emitter swallows transport failures like UDPEmitter.
    recorder.begin_segment('evidence-svc')
    recorder.end_segment()

    rows = ledger.reconcile()
    assert rows[0]['outcome'] == 'sampled_not_sent'
    statuses = [d['status'] for d in ledger.send_records()]
    assert statuses == ['failed']
    assert ledger.send_records()[0]['error']
    assert transport.messages == []


def test_evidence_sink_failure_never_breaks_sampling():
    sampler = DefaultSampler()
    sampler._started = True

    def exploding_sink(_event):
        raise RuntimeError('evidence sink must be fail-safe')

    sampler.evidence_sink = exploding_sink
    # Cache is unloaded -> centralized path expires -> local fallback decides.
    decision = sampler.should_trace({'service': 'evidence-svc'})
    assert decision in (True, False, 'Default') or isinstance(decision, (bool, str))


def test_ledger_export_round_trip(tmp_path):
    ledger = EvidenceLedger()
    credential = ledger.issue(request={'method': 'GET', 'path': '/x'},
                              request_id='unit-1', phase='unit')
    ledger.record_decision(credential, {
        'sampled': True,
        'decision_source': 'local_fallback',
        'evaluated_rule_name': 'Default',
    })
    segment = Segment('unit-segment')
    ledger.record_segment(credential, segment, decision=True)
    emitter = EvidenceEmitter(ledger, MemoryTransport())
    emitter.send_entity(segment)

    paths = ledger.export(
        tmp_path / 'sampling.jsonl',
        tmp_path / 'send.jsonl',
        tmp_path / 'recon.json',
        meta={'unit': True},
    )
    sampling = [json.loads(line)
                for line in Path(paths['sampling_evidence']).read_text().splitlines()]
    sends = [json.loads(line)
             for line in Path(paths['send_evidence']).read_text().splitlines()]
    recon = json.loads(Path(paths['reconciliation']).read_text())

    assert sampling[0]['request_id'] == 'unit-1'
    assert sends[0]['credential_id'] == credential.credential_id
    assert recon['rows'][0]['outcome'] == 'sampled_sent'
    assert recon['meta']['unit'] is True


def test_evidence_disabled_by_default_keeps_recorder_contract():
    # A plain recorder without a ledger must keep its original contract:
    # evidence stays None and the configured emitter still receives the
    # finished segment exactly once.
    class _CaptureEmitter:
        def __init__(self):
            self.entities = []

        def send_entity(self, entity):
            self.entities.append(entity)

        def set_daemon_address(self, address):
            return None

    recorder = AWSXRayRecorder()
    capture = _CaptureEmitter()
    recorder.configure(sampling=True, emitter=capture,
                       sampler=_FixedRuleSampler())
    assert recorder.evidence is None
    segment = recorder.begin_segment('plain')
    recorder.end_segment()
    assert capture.entities == [segment]
