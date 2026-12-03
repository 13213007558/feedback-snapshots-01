"""Read-only review of a current value and an historical one.

:class:`ReviewSession` opens two ordinary connections to the same
database: one that follows the current state and one fixed to the
historical boundary given by the caller.  The same object id can then
be read from both views.

Evidence is optional.  Without it a result only records what the caller
asked for: the ``at``/``before`` value and its normalized boundary.
With ``evidence=True`` the result also records the transaction id of the
record selected by each view and the version reported by the loaded
object, so the origin of the value can be checked instead of assumed.

Historical connections stay read-only; this module never writes through
them.
"""

from persistent.interfaces import GHOST

from transaction import TransactionManager

from ZODB.DB import getTID
from ZODB.POSException import POSKeyError


#: Only the caller's query boundary is known.
BOUNDARY = 'boundary'
#: The record selected by the view was identified.
RECORD = 'record'


class ReviewEvidence:
    """What is known about the version behind one reviewed value.

    ``requested`` and ``requested_boundary`` describe the caller's
    request.  ``record_tid`` is the transaction id of the record the
    view selected, and ``object_serial`` is the version the loaded
    object reports.  ``next_tid``, when the storage exposes it, is the
    revision that follows the selected record.

    ``provenance`` is :data:`BOUNDARY` when no evidence was requested
    and :data:`RECORD` otherwise.
    """

    __slots__ = (
        'oid',
        'view',
        'requested',
        'requested_boundary',
        'record_tid',
        'next_tid',
        'object_serial',
        'connection_before',
        'connection_reused',
        'provenance',
    )

    def __init__(self, oid, view, requested=None,
                 requested_boundary=None, record_tid=None,
                 next_tid=None, object_serial=None,
                 connection_before=None, connection_reused=False):
        self.oid = oid
        self.view = view
        self.requested = requested
        self.requested_boundary = requested_boundary
        self.record_tid = record_tid
        self.next_tid = next_tid
        self.object_serial = object_serial
        self.connection_before = connection_before
        self.connection_reused = connection_reused
        self.provenance = RECORD if record_tid is not None else BOUNDARY

    def is_boundary_only(self):
        """Was only the caller's query boundary recorded?"""
        return self.provenance == BOUNDARY

    def proves_origin(self, tid=None):
        """Does the selected record match the version the object reports?

        A specific ``tid`` may be required as well.  This is ``False``
        for boundary-only evidence, for an object that never reported a
        version, and whenever the record and the object disagree.
        """
        if self.provenance != RECORD or self.record_tid is None:
            return False
        if self.object_serial is None:
            return False
        if self.object_serial != self.record_tid:
            return False
        return tid is None or self.record_tid == tid

    def explains_boundary(self):
        """Was the record selected from the requested side of the boundary?

        For historical evidence this means the selected revision is
        older than the boundary and, when known, the following revision
        is at or after it.  There is no caller boundary in the current
        view.
        """
        if self.provenance != RECORD or self.requested_boundary is None:
            return False
        if not self.record_tid < self.requested_boundary:
            return False
        return (self.next_tid is None
                or self.next_tid >= self.requested_boundary)

    def as_dict(self):
        """Return a plain, JSON-friendly description of the evidence."""
        return {
            'oid': _hex(self.oid),
            'view': self.view,
            'requested': _request_repr(self.requested),
            'requested_boundary': _hex(self.requested_boundary),
            'record_tid': _hex(self.record_tid),
            'next_tid': _hex(self.next_tid),
            'object_serial': _hex(self.object_serial),
            'provenance': self.provenance,
            'connection_before': _hex(self.connection_before),
            'connection_reused': self.connection_reused,
        }


class ReviewedObject:
    """One value seen in one view, with its optional evidence."""

    __slots__ = ('view', 'value', 'evidence')

    def __init__(self, view, value, evidence):
        self.view = view
        self.value = value
        self.evidence = evidence

    def __repr__(self):
        return '<ReviewedObject %s value=%r>' % (self.view, self.value)


class Review:
    """The same object id as seen in the current and historical views."""

    __slots__ = ('oid', 'current', 'historical')

    def __init__(self, oid, current, historical):
        self.oid = oid
        self.current = current
        self.historical = historical

    @property
    def current_value(self):
        return self.current.value

    @property
    def historical_value(self):
        return self.historical.value

    def entries(self):
        return (self.current, self.historical)

    def __iter__(self):
        return iter(self.entries())

    def __repr__(self):
        return '<Review oid=%s current=%r historical=%r>' % (
            _hex(self.oid), self.current_value, self.historical_value)


class ReviewSession:
    """Read the current and historical views of the same object.

    ``at`` and ``before`` have the same meaning as for
    :meth:`ZODB.DB.open`; one of them is required.  The session manages
    its own transaction manager and starts a fresh read transaction for
    every :meth:`read`, so a current value written between reads is
    observed while the historical view stays fixed.

    :meth:`reuse_reader` returns the historical connection to the
    database pool and opens it again for the same boundary.  The
    returned flag says whether the same connection object came back.
    Later evidence records that it was reused.
    """

    def __init__(self, db, at=None, before=None):
        if at is None and before is None:
            raise ValueError('a review requires `at` or `before`')
        self.db = db
        self._requested = at if at is not None else before
        self.boundary = getTID(at, before)
        self._current = None
        self._historical = None
        self._reader_reused = False
        self._closed = False
        self.transaction_manager = TransactionManager()

    @property
    def current_connection(self):
        self._open()
        return self._current

    @property
    def historical_connection(self):
        self._open()
        return self._historical

    @property
    def reader_reused(self):
        """Did the last :meth:`reuse_reader` call return the same reader?"""
        return self._reader_reused

    def _open(self):
        if self._closed:
            raise ValueError('the review session is closed')
        if self._current is None:
            self._current = self.db.open(
                transaction_manager=self.transaction_manager)
        if self._historical is None:
            self._historical = self.db.open(
                transaction_manager=self.transaction_manager,
                before=self.boundary)

    def reuse_reader(self):
        """Return the historical reader to the pool and borrow it again.

        Returns ``True`` when the database handed back the same
        :class:`~ZODB.Connection.Connection` object.
        """
        self._open()
        old = self._historical
        self.transaction_manager.abort()
        old.close()
        self._historical = self.db.open(
            transaction_manager=self.transaction_manager,
            before=self.boundary)
        self._reader_reused = self._historical is old
        return self._reader_reused

    def read(self, oid, evidence=False):
        """Read ``oid`` from the current and historical views.

        Without ``evidence`` the returned :class:`ReviewEvidence` only
        records the caller's request and the normalized boundary.  With
        ``evidence=True`` the record selected by each view and the
        version reported by the object are recorded as well.
        """
        self._open()
        self.transaction_manager.begin()
        current = self._reviewed(self._current, 'current', oid, evidence)
        historical = self._reviewed(
            self._historical, 'historical', oid, evidence,
            requested_boundary=self.boundary)
        return Review(oid, current, historical)

    def _reviewed(self, conn, view, oid, evidence, requested_boundary=None):
        value = conn.get(oid)
        if value._p_state == GHOST:
            value._p_activate()

        if not evidence:
            return ReviewedObject(view, value, ReviewEvidence(
                oid, view,
                requested=self._requested if view == 'historical' else None,
                requested_boundary=requested_boundary,
                connection_before=conn.before,
                connection_reused=self._reader_reused,
            ))

        _, record_tid = conn._storage.load(oid)
        object_serial = value._p_serial
        if object_serial == b'\x00' * 8:
            object_serial = None
        next_tid = None
        if requested_boundary is not None:
            next_tid = _next_tid(self.db, oid, requested_boundary)

        return ReviewedObject(view, value, ReviewEvidence(
            oid, view,
            requested=self._requested if view == 'historical' else None,
            requested_boundary=requested_boundary,
            record_tid=record_tid,
            next_tid=next_tid,
            object_serial=object_serial,
            connection_before=conn.before,
            connection_reused=self._reader_reused,
        ))

    def close(self):
        """Abort the review transaction and close both connections."""
        if self._closed:
            return
        self._closed = True
        try:
            self.transaction_manager.abort()
        except Exception:
            pass
        for conn in (self._historical, self._current):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
        self._historical = self._current = None

    def __enter__(self):
        self._open()
        return self

    def __exit__(self, t, v, tb):
        self.close()


def _next_tid(db, oid, boundary):
    """Return the revision after the record selected before ``boundary``."""
    try:
        record = db.storage.loadBefore(oid, boundary)
    except (AttributeError, NotImplementedError, POSKeyError):
        return None
    return None if record is None else record[2]


def _hex(value):
    """Return the hex form of an 8-byte tid or oid, or None."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _request_repr(value):
    """Describe the caller's ``at``/``before`` value in a plain form."""
    if value is None:
        return None
    if isinstance(value, bytes):
        return {'tid': value.hex()}
    if hasattr(value, 'isoformat'):
        return {'datetime': value.isoformat()}
    return str(value)


def review(db, oid, at=None, before=None, evidence=False):
    """Read ``oid`` once from both views and close the session.

    This is a convenience wrapper around :class:`ReviewSession` for
    callers that only need one comparison.  Use the session directly to
    read several ids or to exercise reader reuse.
    """
    with ReviewSession(db, at=at, before=before) as session:
        return session.read(oid, evidence=evidence)


__all__ = [
    'BOUNDARY',
    'RECORD',
    'Review',
    'ReviewEvidence',
    'ReviewSession',
    'ReviewedObject',
    'review',
]
