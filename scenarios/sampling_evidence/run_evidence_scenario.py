#!/usr/bin/env python3
"""
Sampling evidence scenario: from decision to the fragment actually sent.

This is the reproducible on-call story for UID 57305. It drives the *real*
AWS X-Ray SDK contracts - ``DefaultSampler`` -> ``RuleCache`` ->
``LocalSampler`` fallback, ``AWSXRayRecorder.begin_segment/end_segment``
and the recorder emitter seam - with three controlled doubles:

* ``FakeClock`` + ``controlled_time`` make the remote rule cache age past
  its TTL inside a single deterministic run;
* ``ControllableCatalog`` is a scripted stand-in for the X-Ray sampling
  control plane (rule generations, targets/quota, a one-shot fetch outage,
  and two generations that both contain a rule named ``checkout``);
* ``MemoryTransport`` + ``EvidenceEmitter`` capture every fragment the
  recorder really hands to the emitter, and can script a drop/error to
  reproduce "sampled but not sent".

The scenario runs fifteen normal HTTP-style requests through the same
decision helper the Flask/Django middleware use
(``aws_xray_sdk.ext.util.calculate_sampling_decision``) and writes two
evidence streams plus a reconciliation report into ``evidence/``:

* ``sampling_evidence.jsonl`` - one row per request: adopted decision,
  decision source, remote rule-cache state, matched/local rule snapshot;
* ``send_evidence.jsonl``    - one row per emitter handoff: delivery status
  and the exact serialized fragment document for ``sent`` rows;
* ``reconciliation.json``    - joined per-credential lifecycle outcomes;
* ``scenario_report.md``     - human-readable on-call explanation.

Run from the repository root:

    .venv/bin/python scenarios/sampling_evidence/run_evidence_scenario.py

or with any Python that has the SDK dependencies on ``sys.path``. Use
``--output-dir`` to redirect the artifacts (the pytest suite does this).
"""

import argparse
import contextlib
import json
import logging
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _quiet_sdk_logs():
    # The scenario intentionally triggers one swallowed poller fetch
    # failure; keep that expected production-style log trace out of the CLI
    # console. Library callers (e.g. pytest) keep their own logging config.
    logging.getLogger('aws_xray_sdk').setLevel(logging.CRITICAL)

from aws_xray_sdk import global_sdk_config
from aws_xray_sdk.core import (
    AWSXRayRecorder,
    EvidenceLedger,
    EvidenceEmitter,
    MemoryTransport,
)
from aws_xray_sdk.core.models import http
from aws_xray_sdk.core.models.trace_header import TraceHeader
from aws_xray_sdk.core.sampling.sampler import DefaultSampler
from aws_xray_sdk.core.sampling.sampling_rule import SamplingRule as RemoteSamplingRule
from aws_xray_sdk.ext.util import calculate_sampling_decision


SCENARIO_NAME = 'sampling-decision-to-delivery'
CLOCK_START = datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# Controlled infrastructure
# ---------------------------------------------------------------------------

class FakeClock:
    """Deterministic clock that only moves when the scenario advances it."""

    def __init__(self, start=CLOCK_START):
        self.now_value = float(start)

    def __call__(self):
        return self.now_value

    def advance(self, seconds):
        self.now_value += float(seconds)
        return self.now_value


@contextlib.contextmanager
def controlled_time(clock):
    """Patch the shared ``time.time`` used by the SDK sampling code."""
    original_time = time.time
    time.time = clock
    try:
        yield clock
    finally:
        time.time = original_time


class ControllableCatalog:
    """
    Scripted remote sampling-rule catalog.

    Duck-types the ``ServiceConnector`` surface consumed by
    ``RulePoller``/``TargetPoller`` and ``DefaultSampler.load_settings``:
    ``fetch_sampling_rules``, ``fetch_sampling_target``,
    ``setup_xray_client`` and a settable ``context``.
    """

    def __init__(self, clock):
        self.clock = clock
        self.context = None
        self.current_generation = None
        self.fetch_calls = 0
        self.target_calls = 0
        self.fail_next_rules_fetch = False
        self.last_fetch_error = None
        self.events = []
        self._generations = {}

    def setup_xray_client(self, ip=None, port=None, client=None):
        # The scenario never talks to a real X-Ray endpoint.
        return None

    def add_generation(self, generation, rules, targets=None):
        self._generations[generation] = {
            'rules': list(rules),
            'targets': dict(targets or {}),
        }
        return self

    def activate(self, generation):
        self.current_generation = generation
        self.events.append({
            'at': self.clock(), 'event': 'activate_generation',
            'generation': generation,
        })
        return self

    def fetch_sampling_rules(self):
        self.fetch_calls += 1
        generation = self._generations.get(self.current_generation)
        if generation is None:
            return []
        if self.fail_next_rules_fetch:
            self.fail_next_rules_fetch = False
            self.last_fetch_error = (
                'ConnectionError: controlled catalog endpoint unavailable')
            self.events.append({
                'at': self.clock(), 'event': 'fetch_rules_failed',
                'generation': self.current_generation,
                'error': self.last_fetch_error,
            })
            raise ConnectionError(
                'ControllableCatalog: remote sampling rule endpoint unavailable')

        self.last_fetch_error = None
        rules = [self._build_rule(spec) for spec in generation['rules']]
        self.events.append({
            'at': self.clock(), 'event': 'fetch_rules',
            'generation': self.current_generation,
            'rule_count': len(rules),
            'rule_names': [rule.name for rule in rules],
        })
        return rules

    def fetch_sampling_target(self, rules):
        self.target_calls += 1
        generation = self._generations.get(self.current_generation) or {}
        target_specs = generation.get('targets', {})
        now = int(self.clock())
        targets = {}
        for rule in rules:
            spec = target_specs.get(rule.name)
            if not spec:
                continue
            target = dict(spec)
            if target.get('TTL') == 'future':
                target['TTL'] = now + 3600
            targets[rule.name] = target
        self.events.append({
            'at': self.clock(), 'event': 'fetch_targets',
            'generation': self.current_generation,
            'rule_names': sorted(targets.keys()),
        })
        return targets, now

    @staticmethod
    def _build_rule(spec):
        return RemoteSamplingRule(
            name=spec['name'],
            priority=spec['priority'],
            rate=spec['rate'],
            reservoir_size=spec.get('reservoir_size', 0),
            host=spec.get('host'),
            method=spec.get('method'),
            path=spec.get('path'),
            service=spec.get('service'),
            service_type=spec.get('service_type', '*'),
        )

    def refresh_rules(self, sampler, stage, ledger=None):
        """
        Drive the real ``RulePoller._refresh_cache`` path synchronously.
        The poller itself swallows fetch errors (exactly like production),
        so the cache state afterwards is the observable result.
        """
        cache = sampler._cache
        before = cache.last_updated
        sampler._rule_poller._refresh_cache()
        after = cache.last_updated
        state = 'fresh' if after and after == int(self.clock()) else (
            'expired' if after is not None else 'unloaded')
        event = {
            'at': self.clock(), 'event': 'manual_rule_refresh',
            'stage': stage,
            'fetch_calls': self.fetch_calls,
            'fetch_error': self.last_fetch_error,
            'cache_last_updated_before': before,
            'cache_last_updated_after': after,
            'cache_state_after': state,
            'cache_rule_names': [rule.name for rule in cache.rules],
        }
        self.events.append(event)
        if ledger is not None:
            ledger.add_catalog_event(event)
        return event

    def apply_targets(self, sampler, ledger=None):
        """Apply scripted quota/rate targets through the real cache contract."""
        targets, _freshness = self.fetch_sampling_target(sampler._cache.rules)
        sampler._cache.load_targets(targets)
        event = {
            'at': self.clock(), 'event': 'load_targets',
            'stage': 'apply_targets',
            'targets': {name: {k: v for k, v in target.items()}
                        for name, target in targets.items()},
        }
        if ledger is not None:
            ledger.add_catalog_event(event)
        return targets


# ---------------------------------------------------------------------------
# Scripted rule catalogues
# ---------------------------------------------------------------------------

SERVICE_NAME = 'shop-api'
HOST = 'api.shop.example'

# Generation 1: a remote rule named ``checkout`` with an exact path and
# priority 10, plus a zero-rate ``catalog-browse`` rule that deterministically
# declines (quota 0 + fixed rate 0).
GEN1_RULES = [
    {
        'name': 'checkout', 'priority': 10, 'rate': 1.0,
        'reservoir_size': 1000,
        'host': HOST, 'method': 'POST', 'path': '/checkout/orders',
        'service': SERVICE_NAME, 'service_type': '*',
    },
    {
        'name': 'catalog-browse', 'priority': 20, 'rate': 0.0,
        'reservoir_size': 0,
        'host': HOST, 'method': 'GET', 'path': '/products/*',
        'service': SERVICE_NAME, 'service_type': '*',
    },
]
GEN1_TARGETS = {
    'checkout': {'quota': 1000, 'TTL': 'future', 'interval': 1, 'rate': 1.0},
    'catalog-browse': {'quota': 0, 'TTL': 'future', 'interval': 1, 'rate': 0.0},
}

# Generation 2: the control plane returns a DIFFERENT rule that happens to
# share the name ``checkout`` (priority 5, wildcard path, new fingerprint).
# This is the same-name cross-check: the credential/fingerprint keeps the
# two causes distinguishable.
GEN2_RULES = [
    {
        'name': 'checkout', 'priority': 5, 'rate': 1.0,
        'reservoir_size': 1000,
        'host': HOST, 'method': 'POST', 'path': '/checkout/*',
        'service': SERVICE_NAME, 'service_type': '*',
    },
    {
        'name': 'catalog-browse', 'priority': 20, 'rate': 0.0,
        'reservoir_size': 0,
        'host': HOST, 'method': 'GET', 'path': '/products/*',
        'service': SERVICE_NAME, 'service_type': '*',
    },
]
GEN2_TARGETS = {
    'checkout': {'quota': 1000, 'TTL': 'future', 'interval': 1, 'rate': 1.0},
    'catalog-browse': {'quota': 0, 'TTL': 'future', 'interval': 1, 'rate': 0.0},
}

# Locally valid fallback rules. Local rules have no TTL, so they keep
# deciding after every remote expiry. Rate 1.0 custom rules always sample;
# the default rule (fixed_target 0, rate 0) always declines.
LOCAL_MANIFEST = {
    'version': 2,
    'rules': [
        {
            'description': 'Fallback health/metrics traffic',
            'host': '*', 'http_method': 'GET', 'url_path': '/fallback/*',
            'fixed_target': 0, 'rate': 1.0,
        },
        {
            'description': 'Checkout traffic when remote catalog is unavailable',
            'host': HOST, 'http_method': 'POST', 'url_path': '/checkout/*',
            'fixed_target': 0, 'rate': 1.0,
        },
    ],
    'default': {'fixed_target': 0, 'rate': 0.0},
}


# ---------------------------------------------------------------------------
# Lab wiring and normal-request driver
# ---------------------------------------------------------------------------

@dataclass
class Lab:
    clock: FakeClock
    ledger: EvidenceLedger
    transport: MemoryTransport
    emitter: EvidenceEmitter
    catalog: ControllableCatalog
    sampler: DefaultSampler
    recorder: AWSXRayRecorder


def build_lab(clock_start=CLOCK_START):
    """Wire the real recorder/sampler to the controlled doubles."""
    global_sdk_config.set_sdk_enabled(True)

    clock = FakeClock(clock_start)
    ledger = EvidenceLedger(clock=clock)
    transport = MemoryTransport()
    emitter = EvidenceEmitter(ledger, transport)
    catalog = ControllableCatalog(clock)

    sampler = DefaultSampler()
    # Never spawn the real rule/target poller threads; the scenario drives
    # the same poller refresh method synchronously through the catalog.
    sampler._started = True
    ledger.attach_sampler(sampler)
    sampler.load_local_rules(LOCAL_MANIFEST)
    # Redirect every connector reference the pollers/sampler hold.
    sampler._connector = catalog
    sampler._rule_poller._connector = catalog
    sampler._target_poller._connector = catalog

    recorder = AWSXRayRecorder()
    recorder.configure(
        sampling=True,
        service=SERVICE_NAME,
        sampler=sampler,
        emitter=emitter,
        evidence=ledger,
    )
    # Environment variables must not be able to move the deterministic name.
    recorder.service = SERVICE_NAME
    return Lab(clock, ledger, transport, emitter, catalog, sampler, recorder)


def send_normal_request(lab, request_id, phase, method='GET', path='/',
                        host=HOST, delivery='capture', with_subsegment=False,
                        status_code=200):
    """
    Run one request exactly like a WSGI/Flask X-Ray middleware:
    build the sampling request, ask ``calculate_sampling_decision`` (trace
    header precedence + recorder sampler), begin the segment with the
    decision and the evidence credential, add HTTP metadata, optionally a
    subsegment, then end the segment so the real emitter handoff happens.
    """
    if delivery == 'drop':
        lab.transport.mode = 'drop'
    elif delivery == 'error':
        lab.transport.mode = 'error'
    else:
        lab.transport.mode = 'capture'

    sampling_req = {
        'host': host,
        'method': method,
        'path': path,
        'service': lab.recorder.service,
    }
    credential = lab.ledger.issue(
        request=sampling_req, request_id=request_id, phase=phase)

    try:
        with lab.ledger.scope(credential):
            # No incoming X-Amzn-Trace-Id sampling decision: the SDK rules
            # are the sole decision maker, as for a normal first-hop request.
            trace_header = TraceHeader()
            decision = calculate_sampling_decision(
                trace_header=trace_header,
                recorder=lab.recorder,
                sampling_req=sampling_req,
            )

            segment = lab.recorder.begin_segment(
                name=lab.recorder.service,
                sampling=decision,
                evidence_credential=credential,
            )
            segment.put_http_meta(http.METHOD, method)
            segment.put_http_meta(http.URL, 'https://%s%s' % (host, path))
            segment.put_http_meta(http.STATUS, status_code)
            if getattr(segment, 'sampled', False):
                segment.put_annotation('request_id', request_id)

            if with_subsegment and getattr(segment, 'sampled', False):
                subsegment = lab.recorder.begin_subsegment('downstream-call')
                subsegment.put_annotation('request_id', request_id)
                lab.recorder.end_subsegment()

            lab.recorder.end_segment()
    finally:
        lab.transport.mode = 'capture'

    return credential


# ---------------------------------------------------------------------------
# Scenario definition and verification
# ---------------------------------------------------------------------------

# Expected reconciliation outcome for every scripted request.
EXPECTED = {
    'R01': ('remote-healthy', 'sampled_sent', 'centralized_remote_rule', 'checkout', 'fresh'),
    'R02': ('remote-healthy', 'not_sampled', 'centralized_remote_rule', 'catalog-browse', 'fresh'),
    'R03': ('remote-healthy', 'sampled_sent', 'centralized_remote_rule', 'checkout', 'fresh'),
    'R04': ('remote-expired', 'sampled_sent', 'local_fallback', 'local-rule[0]', 'expired'),
    'R05': ('remote-expired', 'sampled_sent', 'local_fallback', 'local-rule[0]', 'expired'),
    'R06': ('remote-expired', 'sampled_sent', 'local_fallback', 'local-rule[1]', 'expired'),
    'R07': ('remote-expired', 'not_sampled', 'local_fallback', 'Default', 'expired'),
    'R08': ('brief-fallback-outage', 'sampled_not_sent', 'local_fallback', 'local-rule[0]', 'expired'),
    'R09': ('brief-fallback-outage', 'sampled_sent', 'local_fallback', 'local-rule[0]', 'expired'),
    'R10': ('remote-recovered-same-name', 'sampled_sent', 'centralized_remote_rule', 'checkout', 'fresh'),
    'R11': ('remote-recovered-same-name', 'sampled_sent', 'centralized_remote_rule', 'checkout', 'fresh'),
    'R12': ('remote-recovered-same-name', 'not_sampled', 'centralized_remote_rule', 'catalog-browse', 'fresh'),
    'R13': ('continue-local-valid-rules', 'sampled_sent', 'local_fallback', 'local-rule[1]', 'expired'),
    'R14': ('continue-local-valid-rules', 'sampled_sent', 'local_fallback', 'local-rule[0]', 'expired'),
    'R15': ('continue-local-valid-rules', 'not_sampled', 'local_fallback', 'Default', 'expired'),
}

REQUEST_PLAN = [
    # phase A: remote catalog healthy, gen 1
    ('R01', 'remote-healthy', 'POST', '/checkout/orders', 'capture', True),
    ('R02', 'remote-healthy', 'GET', '/products/42', 'capture', False),
    ('R03', 'remote-healthy', 'POST', '/checkout/orders', 'capture', False),
    # phase B: remote cache past TTL -> local valid rules take over
    ('R04', 'remote-expired', 'GET', '/fallback/health', 'capture', False),
    ('R05', 'remote-expired', 'GET', '/fallback/metrics', 'capture', False),
    ('R06', 'remote-expired', 'POST', '/checkout/orders', 'capture', False),
    ('R07', 'remote-expired', 'GET', '/no-local-rule-matches', 'capture', False),
    # phase C: control plane briefly unreachable; one sampled fragment dropped
    ('R08', 'brief-fallback-outage', 'GET', '/fallback/ready', 'drop', False),
    ('R09', 'brief-fallback-outage', 'GET', '/fallback/ready', 'capture', True),
    # phase D: remote recovers with gen 2 that reuses the name checkout
    ('R10', 'remote-recovered-same-name', 'POST', '/checkout/orders', 'capture', True),
    ('R11', 'remote-recovered-same-name', 'POST', '/checkout/orders', 'capture', False),
    ('R12', 'remote-recovered-same-name', 'GET', '/products/9', 'capture', False),
    # phase E: remote expires again; locally valid rules keep serving
    ('R13', 'continue-local-valid-rules', 'POST', '/checkout/orders', 'capture', False),
    ('R14', 'continue-local-valid-rules', 'GET', '/fallback/live', 'capture', False),
    ('R15', 'continue-local-valid-rules', 'GET', '/unknown/route', 'capture', False),
]


@dataclass
class ScenarioResult:
    lab: Lab
    output_dir: Path
    paths: dict
    rows_by_request: dict
    checks: list = field(default_factory=list)
    report_markdown: str = ''

    @property
    def ledger(self):
        return self.lab.ledger


def run_scenario(output_dir=None, write_report=True):
    output_dir = Path(output_dir) if output_dir else REPO_ROOT / 'evidence'
    output_dir.mkdir(parents=True, exist_ok=True)

    lab = build_lab()

    with controlled_time(lab.clock):
        # Phase A: healthy remote catalog generation 1.
        lab.catalog.add_generation(1, GEN1_RULES, GEN1_TARGETS).activate(1)
        lab.catalog.refresh_rules(lab.sampler, 'remote-healthy-gen1', lab.ledger)
        lab.catalog.apply_targets(lab.sampler, lab.ledger)

        for request_id, phase, method, path, delivery, with_sub in REQUEST_PLAN:
            if request_id == 'R04':
                # Phase B starts by ageing the cache beyond the 1h TTL.
                lab.clock.advance(3601)
            elif request_id == 'R08':
                # Phase C: one failed rule refresh during the expired window.
                lab.clock.advance(60)
                lab.catalog.fail_next_rules_fetch = True
                lab.catalog.refresh_rules(lab.sampler, 'brief-outage-refresh-fails', lab.ledger)
            elif request_id == 'R10':
                # Phase D: remote recovered with generation 2 (same rule name).
                lab.clock.advance(5)
                lab.catalog.add_generation(2, GEN2_RULES, GEN2_TARGETS).activate(2)
                lab.catalog.refresh_rules(lab.sampler, 'remote-recovered-gen2-same-name', lab.ledger)
                lab.catalog.apply_targets(lab.sampler, lab.ledger)
            elif request_id == 'R13':
                # Phase E: gen2 cache also ages out; local rules remain valid.
                lab.clock.advance(3601)

            send_normal_request(
                lab, request_id, phase, method=method, path=path,
                delivery=delivery, with_subsegment=with_sub)

    counts = lab.ledger.counts()
    paths = lab.ledger.export(
        output_dir / 'sampling_evidence.jsonl',
        output_dir / 'send_evidence.jsonl',
        output_dir / 'reconciliation.json',
        meta={
            'scenario': SCENARIO_NAME,
            'clock_start_utc': datetime.fromtimestamp(CLOCK_START, tz=timezone.utc).isoformat(),
            'expected_request_count': len(REQUEST_PLAN),
            'story': 'remote expiry -> brief fallback/outage -> same-name remote recovery -> sustained local rules',
        },
    )

    rows = lab.ledger.reconcile()
    rows_by_request = {row['request_id']: row for row in rows}
    checks = verify(lab, rows_by_request, counts)

    report = render_report(lab, rows_by_request, counts, paths, checks) if write_report else ''
    if write_report:
        (output_dir / 'scenario_report.md').write_text(report, encoding='utf-8')

    result = ScenarioResult(
        lab=lab, output_dir=output_dir, paths=paths,
        rows_by_request=rows_by_request, checks=checks,
        report_markdown=report,
    )

    failed = [check for check in checks if not check['ok']]
    if failed:
        details = '; '.join('%s: %s' % (c['name'], c['detail']) for c in failed)
        raise AssertionError('Scenario evidence verification failed: %s' % details)
    return result


def check(checks, name, ok, detail=''):
    checks.append({'name': name, 'ok': bool(ok), 'detail': str(detail)})


def verify(lab, rows_by_request, counts):
    checks = []

    check(checks, 'request_count', len(rows_by_request) == len(EXPECTED),
          'got %d rows' % len(rows_by_request))
    check(checks, 'counts_matrix',
          counts.get('not_sampled') == 4
          and counts.get('sampled_sent') == 10
          and counts.get('sampled_not_sent') == 1,
          counts)

    for request_id, expected in EXPECTED.items():
        phase, outcome, source, rule, cache_status = expected
        row = rows_by_request.get(request_id)
        if row is None:
            check(checks, 'row-%s' % request_id, False, 'missing reconciliation row')
            continue
        ok = (row['phase'] == phase
              and row['outcome'] == outcome
              and row['decision_source'] == source
              and row['evaluated_rule_name'] == rule
              and row['cache_status'] == cache_status)
        check(checks, 'expect-%s' % request_id, ok,
              'phase=%s outcome=%s source=%s rule=%s cache=%s' % (
                  row['phase'], row['outcome'], row['decision_source'],
                  row['evaluated_rule_name'], row['cache_status']))

    # The sampled-but-not-sent request must have a dropped delivery record
    # and no captured fragment in the memory transport.
    r08 = rows_by_request['R08']
    check(checks, 'R08_dropped_delivery',
          r08['outcome'] == 'sampled_not_sent'
          and r08['delivery_statuses'] == ['dropped']
          and r08['sent_payload_sha256'] is None,
          r08['delivery_statuses'])
    outage_events = [
        event for event in lab.ledger.catalog_events
        if event.get('stage') == 'brief-outage-refresh-fails'
        and event.get('fetch_error')
        and event.get('cache_state_after') == 'expired'
    ]
    check(checks, 'brief_outage_refresh_failure_recorded',
          len(outage_events) == 1,
          [e.get('fetch_error') for e in lab.ledger.catalog_events
           if e.get('stage') == 'brief-outage-refresh-fails'])
    check(checks, 'memory_transport_captured_only_sends',
          len(lab.transport.messages) == counts['sent_fragments'] == 10,
          'messages=%d sent_records=%d' % (
              len(lab.transport.messages), counts['sent_fragments']))

    # Every sent evidence payload joins back to its sampling segment id and
    # carries the same credential id on both streams.
    send_rows = lab.ledger.send_records()
    sent_rows = [row for row in send_rows if row['status'] == 'sent']
    join_ok = True
    join_detail = []
    for delivery in sent_rows:
        cred_id = delivery['credential_id']
        sampling = next((r for r in lab.ledger.sampling_records()
                         if r['credential_id'] == cred_id), None)
        payload = delivery.get('payload') or {}
        if (sampling is None
                or delivery['segment']['segment_id'] != sampling['segment']['segment_id']
                or payload.get('id') != delivery['segment']['segment_id']
                or payload.get('trace_id') != delivery['segment']['trace_id']):
            join_ok = False
            join_detail.append(cred_id)
    check(checks, 'credential_join_both_streams', join_ok,
          'unjoined=%s' % join_detail)

    # Same rule name across two catalog generations must remain distinct:
    # R01/R03 use gen-1 checkout (priority 10, exact path) while R10/R11 use
    # gen-2 checkout (priority 5, wildcard path).
    sampling_by_req = {row['request_id']: row for row in lab.ledger.sampling_records()}
    gen1 = [sampling_by_req['R01'], sampling_by_req['R03']]
    gen2 = [sampling_by_req['R10'], sampling_by_req['R11']]
    check(checks, 'same_name_distinct_fingerprint',
          all(r['decision']['matched_rule']['name'] == 'checkout' for r in gen1 + gen2)
          and {r['decision']['matched_rule']['priority'] for r in gen1} == {10}
          and {r['decision']['matched_rule']['priority'] for r in gen2} == {5}
          and len({r['credential_id'] for r in gen1 + gen2}) == 4
          and len({r['segment']['segment_id'] for r in gen1 + gen2}) == 4,
          'gen1 priorities=%s gen2 priorities=%s' % (
              [r['decision']['matched_rule']['priority'] for r in gen1],
              [r['decision']['matched_rule']['priority'] for r in gen2]))

    # Identical decisions (same rule + same outcome) still keep per-request
    # identity: R01 vs R03 and R04 vs R05.
    for pair in [('R01', 'R03'), ('R04', 'R05'), ('R10', 'R11'), ('R08', 'R09')]:
        first = rows_by_request[pair[0]]
        second = rows_by_request[pair[1]]
        check(checks, 'distinct_identity-%s-%s' % pair,
              first['credential_id'] != second['credential_id']
              and first['segment']['segment_id'] != second['segment']['segment_id']
              and first['request_id'] != second['request_id'],
              '%s vs %s' % (first['credential_id'], second['credential_id']))

    # The transient credential token must never leak into a wire fragment.
    leak = [doc for doc in lab.transport.messages
            if '_evidence_credential_id' in doc]
    check(checks, 'credential_token_not_serialized', not leak,
          'leaked documents=%d' % len(leak))

    # Remote checkout fragments carry the X-Ray rule name; local decisions
    # return plain True and therefore do not stamp a rule name.
    payloads_by_request = {}
    for delivery in sent_rows:
        payloads_by_request[delivery['request_id']] = delivery['payload']
    check(checks, 'remote_fragment_rule_name',
          all(payloads_by_request[rid].get('aws', {}).get('xray', {})
              .get('sampling_rule_name') == 'checkout'
              for rid in ('R01', 'R03', 'R10', 'R11')),
          'remote checkout fragments must stamp sampling_rule_name=checkout')
    check(checks, 'local_fragment_has_no_remote_rule_name',
          all('sampling_rule_name' not in
              payloads_by_request[rid].get('aws', {}).get('xray', {})
              for rid in ('R04', 'R05', 'R06', 'R09', 'R13', 'R14')),
          'local-fallback fragments must not carry a centralized rule name')

    return checks


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

OUTCOME_LABELS = {
    'not_sampled': '未采中 (DummySegment，不调用 emitter)',
    'sampled_sent': '采中且已真实发送',
    'sampled_not_sent': '已采中但未发送 (emitter 丢弃/失败)',
    'sampled_pending': '采中但未见发送记录',
}

SOURCE_LABELS = {
    'centralized_remote_rule': '远端集中规则',
    'local_fallback': '本地规则回退',
    'local_rules': '本地规则',
    'recorder_decision': '记录器给定决定',
    'sdk_disabled': 'SDK 禁用',
}


def render_report(lab, rows_by_request, counts, paths, checks):
    lines = []
    lines.append('# 采样决定 → 远端规则状态 → 实际发送 证据对账')
    lines.append('')
    lines.append('- 场景：`%s`' % SCENARIO_NAME)
    lines.append('- 时钟起点(UTC)：`%s`（可控时钟，TTL=3600s）'
                 % datetime.fromtimestamp(CLOCK_START, tz=timezone.utc).isoformat())
    lines.append('- 证据文件：`sampling_evidence.jsonl`（采样证据）、'
                 '`send_evidence.jsonl`（实际发送证据）、`reconciliation.json`（对账）')
    lines.append('- 计数：凭证 %d；未采中 **%d**；采中已发送 **%d**；'
                 '采中未发送 **%d**；真实片段 %d 条' % (
                     counts['credentials'], counts['not_sampled'],
                     counts['sampled_sent'], counts['sampled_not_sent'],
                     counts['sent_fragments']))
    lines.append('')
    lines.append('## 逐请求对账（正常 HTTP 请求，同一中间件决策路径）')
    lines.append('')
    lines.append('| 请求 | 阶段 | 请求 | 采用决定(来源/规则) | 远端缓存状态 | 片段 trace/segment | emitter 结果 | 结论 |')
    lines.append('| --- | --- | --- | --- | --- | --- | --- | --- |')
    for request_id, _phase, method, path, _delivery, _sub in REQUEST_PLAN:
        row = rows_by_request[request_id]
        req = row['request']
        target = '%s %s' % (req.get('method', method), req.get('path', path))
        source = SOURCE_LABELS.get(row['decision_source'], row['decision_source'] or '-')
        rule = row['evaluated_rule_name'] or '-'
        decision_cell = '%s / `%s`' % (source, rule)
        cache = row['cache_status'] or '-'
        segment = row.get('segment') or {}
        seg_cell = '`%s`<br>`%s`' % (
            (segment.get('trace_id') or '-')[:19],
            (segment.get('segment_id') or '-'))
        deliveries = ', '.join(row['delivery_statuses']) or '未调用'
        outcome = OUTCOME_LABELS.get(row['outcome'], row['outcome'])
        lines.append('| %s | %s | %s | %s | %s | %s | %s | %s |' % (
            request_id, row['phase'], target, decision_cell, cache,
            seg_cell, deliveries, outcome))
    lines.append('')
    lines.append('## 值班结论：同类请求为什么去向不同')
    lines.append('')
    lines.append('1. **未采中（4 个：R02、R07、R12、R15）**：采样决定为负，'
                 '记录器创建 `DummySegment`，`_send_segment` 因 `segment.sampled` '
                 '为假而**不调用 emitter**。R02/R12 是远端 `catalog-browse` '
                 '规则 quota=0 且 rate=0 的确定性拒绝；R07/R15 是远端缓存过期后'
                 '本地默认规则 fixed_target=0/rate=0 的拒绝。采样证据行保留了各自'
                 '命中的规则快照与随机/配额细节。')
    lines.append('2. **采中且真实发送（10 个）**：决定为规则名（远端，片段带 '
                 '`aws.xray.sampling_rule_name`）或 `True`（本地回退，不带远端规则名），'
                 '`EvidenceEmitter` 在真实 emitter 交接点序列化片段并写入 '
                 '`send_evidence.jsonl`，每行内嵌完整片段文档与 sha256。')
    lines.append('3. **已采中但未发送（1 个：R08）**：R08 与 R09 请求形状、命中的'
                 '本地规则、采样决定完全相同，但 R08 的内存 transport 被脚本置为 '
                 '`drop`：采样证据显示 `sampled=true`、来源 `local_fallback`、'
                 '规则 `local-rule[0]`、缓存 `expired`；发送证据只有一条 '
                 '`status=dropped` 记录（附被截留文档的 sha256），内存 emitter '
                 '中没有对应片段。对账因此把它单列为 `sampled_not_sent`，与'
                 '“未采中”严格区分。')
    lines.append('4. **远端规则过期 → 短暂回退 → 继续使用本地有效规则**：')
    lines.append('   - 阶段 `remote-healthy`：gen-1 目录新鲜（`cache_status=fresh`），'
                 'R01/R03 由远端 `checkout`（priority=10，精确路径）采样发出；')
    lines.append('   - 时钟前进超过 `RuleCache.TTL=3600s` 后进入 `remote-expired`：'
                 '`get_matched_rule` 返回 None，`DefaultSampler` 回退 '
                 '`LocalSampler`，R04-R07 全部带 `fallback_reason=remote_rules_expired`；')
    lines.append('   - `brief-fallback-outage`：一次 `fetch_sampling_rules` 抛错，'
                 '`RulePoller._refresh_cache` 按生产逻辑吞掉异常，缓存维持过期，'
                 '回退持续；')
    lines.append('   - `remote-recovered-same-name`：gen-2 目录恢复且**也有名为 '
                 '`checkout` 的规则**（priority=5、`/checkout/*` 通配，指纹不同），'
                 'R10/R11 重新由远端发出；')
    lines.append('   - `continue-local-valid-rules`：gen-2 缓存再次过期，本地清单'
                 '没有 TTL，R13-R15 继续由本地有效规则决定。')
    lines.append('5. **同名/同结果仍能各自归因**：R01/R03 与 R10/R11 的规则名都叫 '
                 '`checkout`、决定都是“采中并发送”，但四条凭证的 '
                 '`credential_id`、trace id、segment id 各不相同，采样证据中的'
                 ' `matched_rule.fingerprint`/priority/路径与 `rule_state` '
                 '（catalog 代次时刻）把 gen-1 与 gen-2 分开；R01 与 R03、'
                 'R04 与 R05、R08 与 R09 即便采样决定相同，也通过 request_id + '
                 '凭证号 + 片段 id 逐一对账。')
    lines.append('')
    lines.append('## 证据如何对上')
    lines.append('')
    lines.append('每条请求有唯一 `credential_id`：')
    lines.append('- `sampling_evidence.jsonl` 行内带 `credential_id`、'
                 '`request_id`、决定与规则状态、`segment.segment_id/trace_id`；')
    lines.append('- 记录器把同一 `credential_id` 作为**临时属性**盖在 segment 上'
                 '（序列化时由 `Entity.to_dict` 剔除，不污染 X-Ray 文档）；')
    lines.append('- `send_evidence.jsonl` 行由 emitter 在真实交接点写出，带同一 '
                 '`credential_id`、segment id、`payload`（真实片段）与 '
                 '`payload_sha256`；')
    lines.append('- `reconciliation.json` 把两份流按凭证 join，输出 '
                 '`not_sampled / sampled_sent / sampled_not_sent` 三态与原因。')
    lines.append('')
    lines.append('## 自检结果')
    lines.append('')
    for check in checks:
        lines.append('- [%s] %s%s' % (
            'PASS' if check['ok'] else 'FAIL', check['name'],
            (' — ' + check['detail']) if check['detail'] and not check['ok'] else ''))
    lines.append('')
    return '\n'.join(lines)


def render_console_summary(result):
    rows = result.rows_by_request
    lines = ['', '=== Sampling evidence scenario: %s ===' % SCENARIO_NAME]
    header = '%-4s %-28s %-24s %-22s %-10s %s' % (
        'REQ', 'PHASE', 'OUTCOME', 'SOURCE/RULE', 'CACHE', 'DELIVERY')
    lines.append(header)
    lines.append('-' * len(header))
    for request_id, _phase, method, path, _d, _s in REQUEST_PLAN:
        row = rows[request_id]
        source_rule = '%s/%s' % (row['decision_source'], row['evaluated_rule_name'] or '-')
        lines.append('%-4s %-28s %-24s %-22s %-10s %s' % (
            request_id, row['phase'], row['outcome'], source_rule[:22],
            row['cache_status'] or '-', ','.join(row['delivery_statuses']) or '-'))
    lines.append('')
    lines.append('Counts: %s' % json.dumps(result.paths['counts'], ensure_ascii=False))
    lines.append('Evidence:')
    for key, value in result.paths.items():
        if key != 'counts':
            lines.append('  %-18s %s' % (key, value))
    failed = [c for c in result.checks if not c['ok']]
    lines.append('Checks: %d passed, %d failed' % (
        len(result.checks) - len(failed), len(failed)))
    lines.append('')
    return '\n'.join(lines)


def main(argv=None):
    _quiet_sdk_logs()
    parser = argparse.ArgumentParser(
        description='Run the controlled sampling-decision-to-delivery evidence scenario.')
    parser.add_argument('--output-dir', default=None,
                        help='Directory for the two evidence files and report '
                             '(default: <repo>/evidence)')
    parser.add_argument('--quiet', action='store_true',
                        help='Only print the output paths and counts')
    args = parser.parse_args(argv)

    try:
        result = run_scenario(args.output_dir)
    except AssertionError as exc:
        print('SCENARIO FAILED: %s' % exc, file=sys.stderr)
        return 1

    if args.quiet:
        print(json.dumps(result.paths, ensure_ascii=False, indent=2))
    else:
        print(render_console_summary(result))
        print('Report: %s' % (result.output_dir / 'scenario_report.md'))
    return 0


if __name__ == '__main__':
    sys.exit(main())
