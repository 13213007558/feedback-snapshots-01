"""Reference editing service with explicit namespace-session end and
reclamation semantics.

The service models the scenario in the task brief:

* One Engine.IO connection carries two Socket.IO namespaces, ``/edit`` and
  ``/draft``.
* ``/edit`` holds short-lived editing profiles.  A profile belongs to one
  namespace session (one Socket.IO ``sid`` backed by one Engine.IO session).
  The session gets a generation lease when it opens; ending the namespace
  session revokes the lease and removes the namespace data from the live
  Engine.IO session.  Deferred callbacks carry their lease and are fenced
  before they can write anything, so a callback that resumes after the old
  session was destroyed can never repopulate the session created afterwards.
* ``/draft`` holds approved recovery drafts in an independent :class:`TtlStore`
  with its own (much longer) retention window.  Draft state is not stored in
  the Socket.IO session, so ending or reconnecting the ``/edit`` path leaves
  it readable and writable under its own rules.

The module only depends on the python-socketio session APIs and the standard
library, which makes the scenario reproducible with the locked development
environment.
"""

from __future__ import annotations

import itertools
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

EDIT_NAMESPACE = '/edit'
DRAFT_NAMESPACE = '/draft'

DEFAULT_EDIT_TTL = 30.0
DEFAULT_DRAFT_TTL = 24 * 60 * 60.0
CALLBACK_GATE_TIMEOUT = 10.0


class SessionLifecycleError(Exception):
    """Base class for namespace-session lifecycle violations."""


class SessionReclaimedError(SessionLifecycleError):
    """Raised when a deferred write references an ended or superseded lease."""

    def __init__(self, lease: 'SessionLease', reason: str = 'session ended'):
        self.lease_id = lease.lease_id
        self.namespace = lease.namespace
        self.sid = lease.sid
        self.editor = lease.editor
        self.generation = lease.generation
        self.reason = reason
        super().__init__(
            'stale callback for namespace=%s sid=%s generation=%s '
            'lease=%s cannot commit (%s)' % (
                lease.namespace, lease.sid, lease.generation,
                lease.lease_id, reason))


class RetentionExpiredError(SessionLifecycleError):
    """Raised when state is accessed after its independent retention window."""

    def __init__(self, store_name: str, key: str, expires_at: float,
                 now: float):
        self.store_name = store_name
        self.key = key
        self.expires_at = expires_at
        self.now = now
        super().__init__(
            '%s record %r expired at %.3f (now %.3f)' % (
                store_name, key, expires_at, now))


class CallbackGate:
    """Deterministic suspension point for a deferred server callback.

    ``entered`` is set by the callback once it reaches the suspension point;
    ``release`` unblocks it.  Tests use this to hold the old connection's
    callback pending across disconnect and reconnect.
    """

    def __init__(self, timeout: float = CALLBACK_GATE_TIMEOUT):
        self.timeout = timeout
        self.entered = threading.Event()
        self.release = threading.Event()
        self.enter_count = 0
        self._lock = threading.Lock()

    def enter(self) -> None:
        with self._lock:
            self.enter_count += 1
        self.entered.set()

    def block(self) -> bool:
        self.enter()
        return self.release.wait(self.timeout)

    def release_now(self) -> None:
        self.release.set()

    def reset(self) -> None:
        self.entered.clear()
        self.release.clear()


@dataclass(frozen=True)
class SessionLease:
    """Immutable identity token for one open namespace session."""

    lease_id: str
    namespace: str
    sid: str
    eio_sid: Optional[str]
    editor: str
    generation: int
    opened_at: float


@dataclass
class _LeaseRecord:
    lease: SessionLease
    active: bool = True
    ended_at: Optional[float] = None
    end_reason: Optional[str] = None


class NamespaceSessionGuard:
    """Owns the end/reclamation state of namespace sessions.

    A lease is the actual identity of the namespace session that created a
    deferred callback.  Writes are accepted only while the lease is active
    and still the current lease for its ``(namespace, editor)`` business
    identity.  A reconnect for the same editor opens a new lease and advances
    the current pointer; the old lease can therefore never commit into the
    new session.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._lock = threading.RLock()
        self._records: Dict[str, _LeaseRecord] = {}
        self._by_sid: Dict[tuple, str] = {}
        self._current: Dict[tuple, str] = {}
        self._generation = itertools.count(1)

    def open(self, namespace: str, sid: str, eio_sid: Optional[str],
             editor: str) -> SessionLease:
        lease = SessionLease(
            lease_id=uuid.uuid4().hex,
            namespace=namespace,
            sid=sid,
            eio_sid=eio_sid,
            editor=editor or sid,
            generation=next(self._generation),
            opened_at=self._clock())
        with self._lock:
            self._records[lease.lease_id] = _LeaseRecord(lease=lease)
            self._by_sid[(namespace, sid)] = lease.lease_id
            self._current[(namespace, lease.editor)] = lease.lease_id
        return lease

    def end(self, namespace: str, sid: Optional[str] = None,
            lease_id: Optional[str] = None,
            reason: str = 'disconnect') -> Optional[SessionLease]:
        with self._lock:
            record = None
            if lease_id is not None:
                record = self._records.get(lease_id)
            elif sid is not None:
                lease_id = self._by_sid.get((namespace, sid))
                if lease_id is not None:
                    record = self._records.get(lease_id)
            if record is None:
                return None
            record.active = False
            record.ended_at = self._clock()
            record.end_reason = reason
            self._by_sid.pop((namespace, record.lease.sid), None)
            current_id = self._current.get(
                (namespace, record.lease.editor))
            if current_id == record.lease.lease_id:
                # Keep the pointer for diagnostics; check() requires the
                # record to be active, and open() replaces it on reconnect.
                pass
            return record.lease

    def get_record(self, lease_id: str) -> Optional[_LeaseRecord]:
        with self._lock:
            return self._records.get(lease_id)

    def lease_for_sid(self, namespace: str, sid: str) -> Optional[SessionLease]:
        with self._lock:
            lease_id = self._by_sid.get((namespace, sid))
            record = self._records.get(lease_id) if lease_id else None
            return record.lease if record is not None and record.active else None

    def is_current(self, lease: SessionLease) -> bool:
        with self._lock:
            record = self._records.get(lease.lease_id)
            if record is None or not record.active:
                return False
            return self._current.get((lease.namespace, lease.editor)) \
                == lease.lease_id

    def check(self, lease: SessionLease) -> None:
        """Raise :class:`SessionReclaimedError` unless the lease may write."""
        with self._lock:
            record = self._records.get(lease.lease_id)
            if record is None or not record.active:
                reason = record.end_reason if record is not None else 'unknown lease'
                raise SessionReclaimedError(lease, reason=reason or 'ended')
            if self._current.get((lease.namespace, lease.editor)) \
                    != lease.lease_id:
                raise SessionReclaimedError(
                    lease, reason='superseded by a newer session')

    def active_leases(self, namespace: Optional[str] = None) -> List[SessionLease]:
        with self._lock:
            return [r.lease for r in self._records.values()
                    if r.active and (namespace is None
                                     or r.lease.namespace == namespace)]


class TtlStore:
    """Small thread-safe key/value store with independent retention windows."""

    def __init__(self, ttl: float, clock: Callable[[], float] = time.monotonic,
                 name: str = 'ttl-store'):
        self.ttl = ttl
        self.clock = clock
        self.name = name
        self._lock = threading.RLock()
        self._entries: Dict[str, Dict[str, Any]] = {}

    def put(self, key: str, value: Any, ttl: Optional[float] = None,
            generation: Optional[int] = None) -> None:
        lifetime = self.ttl if ttl is None else ttl
        now = self.clock()
        with self._lock:
            self._entries[key] = {
                'value': value,
                'expires_at': now + lifetime,
                'stored_at': now,
                'generation': generation,
            }

    def get(self, key: str) -> Any:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if self.clock() >= entry['expires_at']:
                del self._entries[key]
                return None
            return entry['value']

    def get_entry(self, key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if self.clock() >= entry['expires_at']:
                del self._entries[key]
                return None
            return dict(entry)

    def delete(self, key: str) -> bool:
        with self._lock:
            return self._entries.pop(key, None) is not None

    def expire(self, now: Optional[float] = None) -> List[str]:
        current = self.clock() if now is None else now
        expired: List[str] = []
        with self._lock:
            for key, entry in list(self._entries.items()):
                if current >= entry['expires_at']:
                    del self._entries[key]
                    expired.append(key)
        return expired

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self.expire()
            return {key: entry['value'] for key, entry in self._entries.items()}

    def __len__(self) -> int:
        with self._lock:
            self.expire()
            return len(self._entries)


def reclaim_namespace_session(server: Any, sid: str,
                              namespace: str) -> Optional[Dict[str, Any]]:
    """Remove and return a namespace's data from its live Engine.IO session.

    This is the explicit end/reclamation operation for a namespace session.
    Socket.IO namespace data is stored as ``engineio_session[namespace]``;
    without this pop the dictionary survives a namespace disconnect and is
    handed to the next namespace connection that reuses the Engine.IO
    session.
    """
    eio_sid = server.manager.eio_sid_from_sid(sid, namespace)
    if eio_sid is None:
        return None
    try:
        eio_session = server.eio.get_session(eio_sid)
    except KeyError:
        return None
    if not isinstance(eio_session, dict):
        return None
    return eio_session.pop(namespace, None)


class EditingService:
    """Wire the two-namespace editing scenario onto a python-socketio server.

    :param sio: a :class:`socketio.Server` (threading async mode is the
        tested configuration).
    :param edit_ttl: retention seconds for short-lived editing profiles.
    :param draft_ttl: retention seconds for approved recovery drafts.
    :param clock: injectable monotonic clock for deterministic TTL checks.
    :param commit_gate: optional :class:`CallbackGate` that suspends the
        deferred edit commit; the acceptance scenario uses it to hold the
        old callback pending across reconnect.
    """

    def __init__(self, sio: Any, edit_ttl: float = DEFAULT_EDIT_TTL,
                 draft_ttl: float = DEFAULT_DRAFT_TTL,
                 clock: Callable[[], float] = time.monotonic,
                 commit_gate: Optional[CallbackGate] = None):
        self.sio = sio
        self.clock = clock
        self.gate = commit_gate
        self.guard = NamespaceSessionGuard(clock=clock)
        self.edit_profiles = TtlStore(edit_ttl, clock=clock, name='edit-profiles')
        self.drafts = TtlStore(draft_ttl, clock=clock, name='recovery-drafts')
        self.events: List[Dict[str, Any]] = []
        self.callback_errors: List[Dict[str, Any]] = []
        self._seq = itertools.count(1)
        self._ledger_lock = threading.RLock()
        self._register_handlers()

    # ------------------------------------------------------------------
    # Observability / deterministic ordering
    # ------------------------------------------------------------------
    def record(self, event: str, **details: Any) -> Dict[str, Any]:
        entry = {'seq': next(self._seq), 'at': self.clock(), 'event': event}
        entry.update(details)
        with self._ledger_lock:
            self.events.append(entry)
        self.sio.logger.info('editing-service: %s %s', event, details)
        return entry

    def event_names(self) -> List[str]:
        with self._ledger_lock:
            return [entry['event'] for entry in self.events]

    def wait_for(self, event: str, timeout: float = 2.0,
                 **match: Any) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._ledger_lock:
                for entry in self.events:
                    if entry['event'] == event and all(
                            entry.get(key) == value
                            for key, value in match.items()):
                        return dict(entry)
            time.sleep(0.01)
        return None

    def seed_approved_draft(self, draft_id: str, body: str,
                             title: str = 'Approved recovery draft',
                             editor: str = 'ada', **extra: Any) -> Dict[str, Any]:
        draft = {
            'draft_id': draft_id,
            'editor': editor,
            'title': title,
            'body': body,
            'status': 'approved',
            'approved_at': self.clock(),
            'updated_at': self.clock(),
            **extra,
        }
        self.drafts.put(draft_id, draft)
        self.record('draft_seeded', draft_id=draft_id, editor=editor)
        return draft

    def engineio_session_snapshot(self) -> Dict[str, Dict[str, Any]]:
        """Return the actual Engine.IO session data keyed by eio sid."""
        snapshot: Dict[str, Dict[str, Any]] = {}
        sockets = getattr(self.sio.eio, 'sockets', {})
        for eio_sid, socket in sockets.items():
            session = getattr(socket, 'session', None)
            if isinstance(session, dict):
                snapshot[eio_sid] = {
                    key: (dict(value) if isinstance(value, dict) else value)
                    for key, value in session.items()}
        return snapshot

    # ------------------------------------------------------------------
    # Handler registration
    # ------------------------------------------------------------------
    def _register_handlers(self) -> None:
        self.sio.on('connect', self.on_edit_connect, namespace=EDIT_NAMESPACE)
        self.sio.on('disconnect', self.on_edit_disconnect,
                    namespace=EDIT_NAMESPACE)
        self.sio.on('edit_update', self.on_edit_update,
                    namespace=EDIT_NAMESPACE)
        self.sio.on('edit_read', self.on_edit_read, namespace=EDIT_NAMESPACE)
        self.sio.on('connect', self.on_draft_connect, namespace=DRAFT_NAMESPACE)
        self.sio.on('disconnect', self.on_draft_disconnect,
                    namespace=DRAFT_NAMESPACE)
        self.sio.on('draft_read', self.on_draft_read, namespace=DRAFT_NAMESPACE)
        self.sio.on('draft_write', self.on_draft_write,
                    namespace=DRAFT_NAMESPACE)
        self.sio.on('draft_approve', self.on_draft_approve,
                    namespace=DRAFT_NAMESPACE)

    @staticmethod
    def _editor_from_auth(auth: Any, sid: str) -> str:
        if isinstance(auth, dict):
            editor = auth.get('editor') or auth.get('user')
            if editor:
                return str(editor)
        return sid

    # ------------------------------------------------------------------
    # /edit namespace: short-lived, session-bound profiles
    # ------------------------------------------------------------------
    def on_edit_connect(self, sid: str, environ: Dict[str, Any],
                        auth: Any = None) -> None:
        editor = self._editor_from_auth(auth, sid)
        eio_sid = self.sio.manager.eio_sid_from_sid(sid, EDIT_NAMESPACE)
        lease = self.guard.open(EDIT_NAMESPACE, sid, eio_sid, editor)
        session = self.sio.get_session(sid, namespace=EDIT_NAMESPACE)
        session['editor'] = editor
        session['lease_id'] = lease.lease_id
        session['generation'] = lease.generation
        self.sio.save_session(sid, session, namespace=EDIT_NAMESPACE)
        self.record('edit_connect', sid=sid, eio_sid=eio_sid, editor=editor,
                   generation=lease.generation, lease_id=lease.lease_id)

    def on_edit_disconnect(self, sid: str, reason: Optional[str] = None) -> None:
        lease = self.guard.lease_for_sid(EDIT_NAMESPACE, sid)
        editor = lease.editor if lease is not None else sid
        generation = lease.generation if lease is not None else None
        eio_sid = self.sio.manager.eio_sid_from_sid(sid, EDIT_NAMESPACE)
        if eio_sid is not None:
            try:
                eio_session = self.sio.eio.get_session(eio_sid)
            except KeyError:
                eio_session = None
            if isinstance(eio_session, dict):
                current = eio_session.get(EDIT_NAMESPACE)
                if isinstance(current, dict):
                    editor = current.get('editor', editor)
                    generation = current.get('generation', generation)

        ended = self.guard.end(
            EDIT_NAMESPACE, sid=sid,
            lease_id=lease.lease_id if lease is not None else None,
            reason=str(reason or 'client disconnect'))
        reclaimed = reclaim_namespace_session(
            self.sio, sid, EDIT_NAMESPACE)

        store_removed = False
        entry = self.edit_profiles.get_entry(editor)
        if entry is not None and (
                generation is None or entry.get('generation') == generation):
            store_removed = self.edit_profiles.delete(editor)

        self.record('edit_session_ended', sid=sid, editor=editor,
                    eio_sid=eio_sid, generation=generation,
                    reason=str(reason),
                    lease_id=ended.lease_id if ended else None,
                    namespace_data_reclaimed=reclaimed is not None,
                    profile_store_removed=store_removed,
                    reclaimed_keys=sorted(reclaimed.keys())
                    if isinstance(reclaimed, dict) else None)

    def on_edit_update(self, sid: str, payload: Any) -> Dict[str, Any]:
        lease = self.guard.lease_for_sid(EDIT_NAMESPACE, sid)
        if lease is None:
            raise SessionReclaimedError(
                SessionLease(
                    lease_id='unknown', namespace=EDIT_NAMESPACE, sid=sid,
                    eio_sid=None, editor=sid, generation=0,
                    opened_at=self.clock()),
                reason='no active lease for sid')
        if not isinstance(payload, dict):
            raise ValueError('edit_update payload must be an object')

        profile = {
            'name': payload.get('name', ''),
            'fields': payload.get('fields', {}),
            'revision': payload.get('revision', 1),
            'editor': lease.editor,
            'generation': lease.generation,
            'updated_at': self.clock(),
            'expires_at': self.clock() + self.edit_profiles.ttl,
        }

        # The update is applied to the live namespace session first so the
        # ordering "update observed" is fixed before any deferred work.
        session = self.sio.get_session(sid, namespace=EDIT_NAMESPACE)
        session['profile'] = profile
        session['generation'] = lease.generation
        session['lease_id'] = lease.lease_id
        self.sio.save_session(sid, session, namespace=EDIT_NAMESPACE)
        self.record('edit_update_applied', sid=sid, editor=lease.editor,
                    generation=lease.generation, lease_id=lease.lease_id,
                    revision=profile['revision'])

        self.sio.start_background_task(self._deferred_edit_commit, lease,
                                       profile)
        return {'ok': True, 'generation': lease.generation,
                'lease_id': lease.lease_id}

    def _deferred_edit_commit(self, lease: SessionLease,
                              profile: Dict[str, Any]) -> None:
        self.record('edit_callback_started', lease_id=lease.lease_id,
                    generation=lease.generation, sid=lease.sid)
        if self.gate is not None:
            released = self.gate.block()
            self.record('edit_callback_gate_passed',
                        lease_id=lease.lease_id, released=released)
        self.record('edit_callback_resumed', lease_id=lease.lease_id,
                    generation=lease.generation)
        try:
            self.publish_edit(lease, profile)
        except SessionLifecycleError as exc:
            self.callback_errors.append({
                'type': type(exc).__name__,
                'message': str(exc),
                'lease_id': lease.lease_id,
                'generation': lease.generation,
                'namespace': lease.namespace,
                'sid': lease.sid,
                'error': exc,
            })
            self.record('edit_callback_rejected', lease_id=lease.lease_id,
                        generation=lease.generation,
                        error_type=type(exc).__name__,
                        reason=getattr(exc, 'reason', str(exc)))
        except Exception as exc:  # contain callback failures; never kill server
            self.callback_errors.append({
                'type': type(exc).__name__, 'message': str(exc),
                'lease_id': lease.lease_id, 'generation': lease.generation,
                'error': exc})
            self.record('edit_callback_error', lease_id=lease.lease_id,
                        generation=lease.generation,
                        error_type=type(exc).__name__, message=str(exc))
        else:
            self.record('edit_callback_committed', lease_id=lease.lease_id,
                        generation=lease.generation)

    def publish_edit(self, lease: SessionLease,
                     profile: Dict[str, Any]) -> None:
        """Commit a deferred edit write under the lease ownership fence."""
        self.guard.check(lease)

        expires_at = profile.get('expires_at')
        if expires_at is not None and self.clock() >= expires_at:
            raise RetentionExpiredError(
                self.edit_profiles.name, lease.editor, expires_at,
                self.clock())

        eio_sid = self.sio.manager.eio_sid_from_sid(
            lease.sid, EDIT_NAMESPACE)
        if eio_sid is None:
            raise SessionReclaimedError(
                lease, reason='sid no longer maps to an Engine.IO session')
        try:
            eio_session = self.sio.eio.get_session(eio_sid)
        except KeyError as exc:
            raise SessionReclaimedError(
                lease, reason='Engine.IO session is gone') from exc

        current_session = eio_session.get(EDIT_NAMESPACE)
        if not isinstance(current_session, dict) or \
                current_session.get('lease_id') != lease.lease_id:
            raise SessionReclaimedError(
                lease, reason='namespace session was reclaimed or replaced')

        self.edit_profiles.put(lease.editor, profile,
                               generation=lease.generation)
        current_session['profile'] = profile
        current_session['generation'] = lease.generation
        eio_session[EDIT_NAMESPACE] = current_session

    def _session_profile_if_live(self, session: Dict[str, Any]
                                 ) -> Optional[Dict[str, Any]]:
        profile = session.get('profile')
        if not isinstance(profile, dict):
            return None
        expires_at = profile.get('expires_at')
        if expires_at is not None and self.clock() >= expires_at:
            session.pop('profile', None)
            return None
        return profile

    def reap_expired_edit_profiles(
            self, now: Optional[float] = None) -> List[Tuple[str, str]]:
        """Purge expired edit profiles from live Engine.IO sessions.

        Returns ``(eio_sid, sid-ish editor)`` pairs that were reaped.  The
        namespace session itself stays open; only the short-lived profile
        crosses its retention boundary.
        """
        current = self.clock() if now is None else now
        reaped: List[Tuple[str, str]] = []
        for eio_sid, socket in list(getattr(self.sio.eio, 'sockets', {}).items()):
            eio_session = getattr(socket, 'session', None)
            if not isinstance(eio_session, dict):
                continue
            ns_session = eio_session.get(EDIT_NAMESPACE)
            if not isinstance(ns_session, dict):
                continue
            profile = ns_session.get('profile')
            if isinstance(profile, dict):
                expires_at = profile.get('expires_at')
                if expires_at is not None and current >= expires_at:
                    ns_session.pop('profile', None)
                    reaped.append((eio_sid, str(ns_session.get('editor', ''))))
                    self.record('edit_profile_expired', eio_sid=eio_sid,
                                editor=ns_session.get('editor'),
                                generation=profile.get('generation'))
        self.edit_profiles.expire(current)
        return reaped

    def on_edit_read(self, sid: str) -> Dict[str, Any]:
        lease = self.guard.lease_for_sid(EDIT_NAMESPACE, sid)
        editor = lease.editor if lease is not None else sid
        session = self.sio.get_session(sid, namespace=EDIT_NAMESPACE)
        live_profile = self._session_profile_if_live(session)
        stored = self.edit_profiles.get(editor)
        return {
            'editor': editor,
            'generation': session.get('generation'),
            'lease_id': session.get('lease_id'),
            'session_profile': live_profile,
            'store_profile': stored,
        }

    # ------------------------------------------------------------------
    # /draft namespace: approved recovery drafts, independent retention
    # ------------------------------------------------------------------
    def on_draft_connect(self, sid: str, environ: Dict[str, Any],
                         auth: Any = None) -> None:
        editor = self._editor_from_auth(auth, sid)
        session = self.sio.get_session(sid, namespace=DRAFT_NAMESPACE)
        session['editor'] = editor
        self.sio.save_session(sid, session, namespace=DRAFT_NAMESPACE)
        self.record('draft_connect', sid=sid, editor=editor)

    def on_draft_disconnect(self, sid: str, reason: Optional[str] = None) -> None:
        self.record('draft_disconnect', sid=sid, reason=str(reason))

    def on_draft_read(self, sid: str, draft_id: str) -> Optional[Dict[str, Any]]:
        draft = self.drafts.get(draft_id)
        self.record('draft_read', sid=sid, draft_id=draft_id,
                    found=draft is not None)
        return draft

    def on_draft_write(self, sid: str, draft_id: str,
                       patch: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(patch, dict):
            raise ValueError('draft write patch must be an object')
        draft = self.drafts.get(draft_id) or {
            'draft_id': draft_id, 'status': 'draft'}
        draft.update(patch)
        draft['draft_id'] = draft_id
        draft['updated_at'] = self.clock()
        self.drafts.put(draft_id, draft)
        self.record('draft_write', sid=sid, draft_id=draft_id,
                    status=draft.get('status'))
        return dict(draft)

    def on_draft_approve(self, sid: str, draft_id: str) -> Dict[str, Any]:
        draft = self.drafts.get(draft_id)
        if draft is None:
            raise KeyError('unknown draft %r' % draft_id)
        draft['status'] = 'approved'
        draft['approved_at'] = self.clock()
        self.drafts.put(draft_id, draft)
        self.record('draft_approve', sid=sid, draft_id=draft_id)
        return dict(draft)
