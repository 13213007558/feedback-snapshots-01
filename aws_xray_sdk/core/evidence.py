"""
Optional sampling evidence credentials.

The on-call question this module answers is: *for two similar requests, why
did one reach X-Ray while the other only left a local record?*

The SDK normally observes three separate facts in three separate places:

1. the sampling decision actually adopted for a request
   (``DefaultSampler`` / ``LocalSampler``);
2. the state of the centralized rule catalog at decision time
   (fresh, expired, never loaded, or no matching rule -> local fallback);
3. the fragment document that was really handed to the emitter
   (``Recorder._send_segment`` -> ``Emitter.send_entity``).

This module adds an opt-in correlation layer. A ``Credential`` (the
"凭证") is issued per request and carries a stable ``credential_id``.
Instrumented samplers report their decision plus a rule-state snapshot to
an ``EvidenceLedger``; the recorder links the produced segment to the same
credential; an ``EvidenceEmitter`` records the exact serialized fragment
(or the drop/failure outcome) at the real emitter handoff. The ledger then
reconciles the three facts into one lifecycle outcome per request:

* ``not_sampled``       - the sampling decision was negative (a DummySegment
                          was created and the emitter was never called);
* ``sampled_sent``      - sampled and the fragment was accepted by the
                          transport (the send evidence embeds the document);
* ``sampled_not_sent``  - sampled (a real Segment exists) but no fragment
                          reached the transport output (dropped or failed).

The layer is fully optional: when no ledger/evidence emitter is configured
the recorder and samplers follow their original code paths.
"""

import contextlib
import contextvars
import hashlib
import json
import logging
import threading
import time
import uuid
from pathlib import Path

log = logging.getLogger(__name__)

EVIDENCE_SCHEMA_VERSION = 1

# Transient attribute stamped on the segment object so the emitter can
# resolve the credential. ``Entity.to_dict`` explicitly strips this key so
# the correlation token never leaks into the X-Ray fragment document.
EVIDENCE_CREDENTIAL_ATTR_KEY = '_evidence_credential_id'

# Lifecycle outcomes produced by ``EvidenceLedger.reconcile``.
OUTCOME_NOT_SAMPLED = 'not_sampled'
OUTCOME_SAMPLED_SENT = 'sampled_sent'
OUTCOME_SAMPLED_NOT_SENT = 'sampled_not_sent'
OUTCOME_SAMPLED_PENDING = 'sampled_pending'

# Decision sources recorded by the instrumented samplers/recorder.
SOURCE_CENTRALIZED = 'centralized_remote_rule'
SOURCE_LOCAL_FALLBACK = 'local_fallback'
SOURCE_LOCAL_RULES = 'local_rules'
SOURCE_RECORDER = 'recorder_decision'
SOURCE_SDK_DISABLED = 'sdk_disabled'

_active_credential = contextvars.ContextVar(
    'aws_xray_evidence_active_credential', default=None
)


def new_credential_id():
    return 'cred-%s' % uuid.uuid4().hex[:16]


def new_request_id():
    return 'req-%s' % uuid.uuid4().hex[:12]


def sha256_text(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def _clock_now(clock):
    return clock() if clock is not None else time.time()


class Credential:
    """
    A per-request evidence credential.

    A credential is the correlation token that joins the sampling evidence
    stream to the actual-send evidence stream. It is created by
    :class:`EvidenceLedger.issue` (or automatically by the recorder when a
    ledger is attached) and is passed explicitly through
    ``begin_segment(..., evidence_credential=...)``.
    """

    def __init__(self, credential_id=None, request_id=None, sequence=0,
                 request=None, phase=None, created_at=None):
        self.credential_id = credential_id or new_credential_id()
        self.request_id = request_id or new_request_id()
        self.sequence = sequence
        self.request = dict(request or {})
        self.phase = phase
        self.created_at = created_at if created_at is not None else time.time()
        # Rich sampling event reported by an instrumented sampler, or a
        # normalized decision summary recorded by the recorder.
        self.decision = None
        # Snapshot of the Segment produced for the request.
        self.segment = None
        # Delivery records appended by the evidence emitter.
        self.deliveries = []

    def __repr__(self):
        return 'Credential(credential_id=%r, request_id=%r, phase=%r)' % (
            self.credential_id, self.request_id, self.phase)


class EvidenceLedger:
    """
    Thread-safe in-memory book of sampling decisions and fragment deliveries.

    The ledger owns the two evidence streams (sampling records and delivery
    records), joins them by credential id, and can export them as JSONL plus
    a reconciliation document. It never performs network I/O itself.
    """

    def __init__(self, clock=None):
        self._clock = clock
        self._lock = threading.RLock()
        self._credentials = {}
        self._order = []
        self._segment_index = {}
        self._trace_index = {}
        self._sequence = 0
        # Sampler events that arrived without an active credential scope.
        self.standalone_decisions = []
        # Optional scenario/control-plane audit annotations.
        self.catalog_events = []
        self.meta = {}

    # -- credential lifecycle -------------------------------------------------

    def now(self):
        return _clock_now(self._clock)

    def issue(self, request=None, request_id=None, phase=None):
        """Create and register a new credential for one normal request."""
        with self._lock:
            self._sequence += 1
            credential = Credential(
                request_id=request_id,
                sequence=self._sequence,
                request=request,
                phase=phase,
                created_at=self.now(),
            )
            self._credentials[credential.credential_id] = credential
            self._order.append(credential.credential_id)
            return credential

    def get(self, credential_id):
        return self._credentials.get(credential_id)

    def resolve(self, key):
        """
        Resolve a :class:`Credential`, a credential id, or a request id.

        Returns ``None`` for ``None``/unknown keys instead of raising so
        recorder integration stays fail-safe.
        """
        if key is None:
            return None
        if isinstance(key, Credential):
            return key
        with self._lock:
            credential = self._credentials.get(key)
            if credential is not None:
                return credential
            for credential_id in self._order:
                candidate = self._credentials[credential_id]
                if candidate.request_id == key:
                    return candidate
        return None

    @contextlib.contextmanager
    def scope(self, credential):
        """
        Bind ``credential`` as the active credential for sampler callbacks
        running in the current context (thread or async task).
        """
        credential_id = credential.credential_id if isinstance(
            credential, Credential) else credential
        token = _active_credential.set(credential_id)
        try:
            yield credential
        finally:
            _active_credential.reset(token)

    def current_credential_id(self):
        return _active_credential.get()

    def attach_sampler(self, sampler):
        """
        Install this ledger as the optional evidence sink of a sampler
        (``DefaultSampler`` or ``LocalSampler``). Returns the sampler so the
        call can be used inline.
        """
        sampler.evidence_sink = self.record_sampler_event
        return sampler

    def add_catalog_event(self, event):
        with self._lock:
            self.catalog_events.append(dict(event))

    # -- recording seams ------------------------------------------------------

    def record_sampler_event(self, event):
        """
        Sink invoked by instrumented samplers with a structured decision
        event. The event is attached to the credential active in
        :meth:`scope`; without one it is kept as a standalone decision so
        evidence is never silently lost.
        """
        event = dict(event or {})
        credential_id = _active_credential.get()
        with self._lock:
            credential = self._credentials.get(credential_id) if credential_id else None
            if credential is None:
                self.standalone_decisions.append(event)
                return None
            if credential.decision is None:
                credential.decision = event
            else:
                for key, value in event.items():
                    if value is not None:
                        credential.decision[key] = value
            return credential

    def record_decision(self, credential, event):
        credential = self.resolve(credential)
        if credential is None:
            credential = self.issue()
        with self._lock:
            credential.decision = dict(event or {})
        return credential

    def record_segment(self, credential, segment, decision=None):
        """
        Link the segment produced by the recorder to a credential and
        capture its identity. Stamps the transient credential attribute on
        the segment so the emitter can find the same credential.
        """
        credential = self.resolve(credential)
        if credential is None:
            credential = self.issue(
                request={'service': getattr(segment, 'name', None)})

        segment_info = self.segment_info(segment)

        with self._lock:
            credential.segment = segment_info
            segment_id = segment_info.get('segment_id')
            trace_id = segment_info.get('trace_id')
            try:
                setattr(segment, EVIDENCE_CREDENTIAL_ATTR_KEY,
                        credential.credential_id)
            except Exception:  # pragma: no cover - defensive for odd entities
                log.debug('could not stamp evidence credential on segment',
                          exc_info=True)
            if segment_id:
                self._segment_index[segment_id] = credential.credential_id
            if trace_id:
                self._trace_index[trace_id] = credential.credential_id
            if decision is not None and credential.decision is None:
                credential.decision = self.decision_summary(decision)
        return credential

    def record_delivery(self, credential=None, entity=None, status='sent',
                        document_text=None, transport=None, error=None,
                        **extra):
        """
        Record one emitter handoff outcome. This is called by
        :class:`EvidenceEmitter` at the exact point where the serialized
        fragment reaches (or fails to reach) the transport.
        """
        credential_id = None
        if isinstance(credential, Credential):
            credential_id = credential.credential_id
        elif isinstance(credential, str):
            credential_id = credential
        if credential_id is None and entity is not None:
            credential_id = (
                getattr(entity, EVIDENCE_CREDENTIAL_ATTR_KEY, None)
                or self._segment_index.get(getattr(entity, 'id', None))
                or self._trace_index.get(getattr(entity, 'trace_id', None))
            )

        credential_obj = self._credentials.get(credential_id) if credential_id else None
        segment_info = self.segment_info(entity) if entity is not None else {}

        payload = None
        payload_digest = None
        payload_bytes = None
        if document_text is not None:
            encoded = document_text.encode('utf-8')
            payload_bytes = len(encoded)
            payload_digest = sha256_text(document_text)
            if status == OUTCOME_SAMPLED_SENT or status == 'sent':
                try:
                    payload = json.loads(document_text)
                except (ValueError, TypeError):
                    payload = document_text

        record = {
            'evidence_kind': 'segment_delivery',
            'schema_version': EVIDENCE_SCHEMA_VERSION,
            'recorded_at': self.now(),
            'credential_id': credential_id,
            'request_id': credential_obj.request_id if credential_obj else None,
            'sequence': credential_obj.sequence if credential_obj else None,
            'phase': credential_obj.phase if credential_obj else None,
            'status': status,
            'transport': transport,
            'segment': segment_info,
            'payload_sha256': payload_digest,
            'payload_bytes': payload_bytes,
            'payload': payload,
            'error': error,
        }
        record.update(extra)

        with self._lock:
            if credential_obj is not None:
                credential_obj.deliveries.append(record)
        return record

    # -- views ----------------------------------------------------------------

    @staticmethod
    def segment_info(entity):
        """Extract JSON-safe identity fields from a segment/subsegment."""
        if entity is None:
            return {}
        rule_name = None
        aws_meta = getattr(entity, 'aws', None)
        if isinstance(aws_meta, dict):
            xray_meta = aws_meta.get('xray')
            if isinstance(xray_meta, dict):
                rule_name = xray_meta.get('sampling_rule_name')
        return {
            'segment_id': getattr(entity, 'id', None),
            'trace_id': getattr(entity, 'trace_id', None),
            'name': getattr(entity, 'name', None),
            'entity_type': (getattr(entity, 'type', None) or 'segment'),
            'sampled': bool(getattr(entity, 'sampled', False)),
            'rule_name': rule_name,
        }

    @staticmethod
    def decision_summary(value):
        """Normalize a raw ``begin_segment`` decision value."""
        if value is False or value == 0:
            return {
                'sampled': False,
                'decision_value': False,
                'adopted_rule_name': None,
                'decision_source': SOURCE_RECORDER,
            }
        if isinstance(value, str):
            return {
                'sampled': True,
                'decision_value': value,
                'adopted_rule_name': value,
                'decision_source': SOURCE_CENTRALIZED,
            }
        return {
            'sampled': True,
            'decision_value': True,
            'adopted_rule_name': None,
            'decision_source': SOURCE_RECORDER,
        }

    def sampling_records(self):
        """Return the sampling evidence stream (one row per credential)."""
        with self._lock:
            credentials = [self._credentials[cid] for cid in self._order]
        return [self.sampling_row(credential) for credential in credentials]

    def sampling_row(self, credential):
        decision = credential.decision or {}
        segment = credential.segment or {}
        sampled = decision.get('sampled')
        if sampled is None:
            sampled = segment.get('sampled', False)
        return {
            'evidence_kind': 'sampling_decision',
            'schema_version': EVIDENCE_SCHEMA_VERSION,
            'recorded_at': credential.created_at,
            'credential_id': credential.credential_id,
            'request_id': credential.request_id,
            'sequence': credential.sequence,
            'phase': credential.phase,
            'request': credential.request,
            'sampled': bool(sampled),
            'decision': decision,
            'segment': segment,
        }

    def send_records(self):
        """Return the actual-send evidence stream (one row per delivery)."""
        with self._lock:
            credentials = [self._credentials[cid] for cid in self._order]
        records = []
        for credential in credentials:
            records.extend(credential.deliveries)
        records.sort(key=lambda row: (row.get('sequence') or 0,
                                      row.get('recorded_at') or 0))
        return records

    def reconcile(self):
        """
        Join sampling and send evidence per credential and classify the
        lifecycle outcome the on-call story needs.
        """
        rows = []
        for credential_id in self._order:
            credential = self._credentials[credential_id]
            sampling = self.sampling_row(credential)
            decision = sampling['decision'] or {}
            delivery_statuses = [d.get('status') for d in credential.deliveries]
            sent = [d for d in credential.deliveries if d.get('status') == 'sent']
            blocked = [d for d in credential.deliveries
                       if d.get('status') in ('dropped', 'failed')]

            if not sampling['sampled']:
                outcome = OUTCOME_NOT_SAMPLED
            elif sent:
                outcome = OUTCOME_SAMPLED_SENT
            elif blocked:
                outcome = OUTCOME_SAMPLED_NOT_SENT
            else:
                outcome = OUTCOME_SAMPLED_PENDING

            rows.append({
                'credential_id': credential.credential_id,
                'request_id': credential.request_id,
                'sequence': credential.sequence,
                'phase': credential.phase,
                'request': credential.request,
                'outcome': outcome,
                'sampled': sampling['sampled'],
                'decision_source': decision.get('decision_source'),
                'evaluated_rule_name': decision.get('evaluated_rule_name'),
                'adopted_rule_name': decision.get('adopted_rule_name'),
                'fallback_reason': decision.get('fallback_reason'),
                'cache_status': ((decision.get('rule_state') or {}).get('status')
                                 if decision.get('rule_state') else None),
                'segment': credential.segment,
                'delivery_statuses': delivery_statuses,
                'sent_payload_sha256': sent[0].get('payload_sha256') if sent else None,
                'blocked_error': blocked[0].get('error') if blocked else None,
            })
        return rows

    def counts(self):
        rows = self.reconcile()
        result = {
            'credentials': len(rows),
            'sampling_records': len(self.sampling_records()),
            'send_records': len(self.send_records()),
            'sent_fragments': sum(1 for r in self.send_records()
                                  if r.get('status') == 'sent'),
        }
        for outcome in (OUTCOME_NOT_SAMPLED, OUTCOME_SAMPLED_SENT,
                        OUTCOME_SAMPLED_NOT_SENT, OUTCOME_SAMPLED_PENDING):
            result[outcome] = sum(1 for row in rows if row['outcome'] == outcome)
        return result

    # -- persistence ----------------------------------------------------------

    @staticmethod
    def _write_jsonl(path, rows):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('w', encoding='utf-8') as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False, default=str))
                handle.write('\n')
        return path

    def export(self, sampling_path, send_path, reconciliation_path=None,
               meta=None):
        """
        Write the two evidence streams as JSONL and the joined
        reconciliation as pretty JSON. Returns the written paths and counts.
        """
        sampling_path = self._write_jsonl(sampling_path, self.sampling_records())
        send_path = self._write_jsonl(send_path, self.send_records())

        reconciliation = {
            'schema_version': EVIDENCE_SCHEMA_VERSION,
            'generated_at': self.now(),
            'counts': self.counts(),
            'meta': dict(self.meta or {}),
            'catalog_events': self.catalog_events,
            'rows': self.reconcile(),
        }
        if meta:
            reconciliation['meta'].update(meta)

        reconciliation_path = Path(reconciliation_path) if reconciliation_path else None
        if reconciliation_path is not None:
            reconciliation_path.parent.mkdir(parents=True, exist_ok=True)
            with reconciliation_path.open('w', encoding='utf-8') as handle:
                json.dump(reconciliation, handle, ensure_ascii=False, indent=2,
                          default=str)

        return {
            'sampling_evidence': str(sampling_path),
            'send_evidence': str(send_path),
            'reconciliation': str(reconciliation_path) if reconciliation_path else None,
            'counts': self.counts(),
        }

    def reset(self):
        with self._lock:
            self._credentials.clear()
            self._order = []
            self._segment_index.clear()
            self._trace_index.clear()
            self._sequence = 0
            self.standalone_decisions = []
            self.catalog_events = []


class MemoryTransport:
    """
    In-memory transport that captures the exact fragment documents handed to
    an :class:`EvidenceEmitter`.

    The ``mode`` switch reproduces the two ways a sampled segment can fail to
    become an X-Ray fragment in a controlled scenario:

    * ``capture`` - the document is stored in :attr:`messages` (sent);
    * ``drop``    - the transport accepts the call but keeps nothing
                    (sampled but not sent, no error);
    * ``error``   - the transport raises (sampled but send failed).
    """

    def __init__(self, mode='capture', error=None):
        self.messages = []
        self.calls = 0
        self.mode = mode
        self.error = error or ConnectionError(
            'MemoryTransport: simulated emitter delivery failure')

    def send(self, document, entity=None):
        self.calls += 1
        if self.mode == 'drop':
            return {'status': 'dropped', 'transport': 'memory-drop'}
        if self.mode == 'error':
            raise self.error
        self.messages.append(document)
        return {'status': 'sent', 'transport': 'memory',
                'index': len(self.messages) - 1}


class EvidenceEmitter:
    """
    Recorder emitter that records the real fragment handoff.

    It serializes the entity with the same ``entity.serialize()`` call the
    default ``UDPEmitter`` uses (the protocol header is transport framing
    and is intentionally not part of the evidence document), delegates the
    bytes to a :class:`MemoryTransport` or any object with a
    ``send(document, entity)`` method, and writes a delivery record into the
    ledger. Transport errors are recorded as ``failed`` and swallowed,
    matching the best-effort contract of :class:`UDPEmitter`.
    """

    def __init__(self, ledger, transport=None):
        self._ledger = ledger
        self._transport = transport or MemoryTransport()

    @property
    def ledger(self):
        return self._ledger

    @property
    def transport(self):
        return self._transport

    def send_entity(self, entity):
        credential_id = getattr(entity, EVIDENCE_CREDENTIAL_ATTR_KEY, None)

        try:
            document = entity.serialize()
        except Exception:  # pragma: no cover - serialization is robust in SDK
            log.exception('EvidenceEmitter failed to serialize entity')
            self._ledger.record_delivery(
                credential=credential_id, entity=entity, status='failed',
                transport=type(self._transport).__name__,
                error='entity.serialize() raised')
            return

        try:
            outcome = self._transport.send(document, entity) or {}
            status = outcome.get('status', 'sent')
            self._ledger.record_delivery(
                credential=credential_id, entity=entity, status=status,
                document_text=document,
                transport=outcome.get('transport',
                                      type(self._transport).__name__),
                error=outcome.get('error'))
        except Exception as exc:
            log.exception('EvidenceEmitter transport failed')
            self._ledger.record_delivery(
                credential=credential_id, entity=entity, status='failed',
                document_text=document,
                transport=type(self._transport).__name__,
                error='%s: %s' % (type(exc).__name__, exc))

    def set_daemon_address(self, address):
        # The memory/evidence emitter has no UDP socket; recorder
        # configuration may still call this for interface compatibility.
        return None
