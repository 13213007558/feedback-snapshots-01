# -----------------------------------------------------------------------------
#   Copyright (c) 2008 by David P. D. Moss. All rights reserved.
#
#   Released under the BSD license. See the LICENSE file for details.
# -----------------------------------------------------------------------------
"""
Replayable approval ledger for team-managed network prefixes.

Multiple teams may approve CIDR prefixes that overlap: a team can hold a
narrow prefix while another team (or the same team) also approves a wider
prefix covering it.  Every grant and revocation is appended to an ordered,
serializable event log, so the exact same ledger state can be rebuilt
(replayed) from the log alone.

Revocation is *contribution scoped*: revoking an approval removes only the
contribution made by that single approval.  Other approvals covering the same
addresses keep supporting them, and replaying an already applied revocation
is a harmless no-op.

Two derived views are offered:

* :meth:`ApprovalLedger.compact_cidrs` returns the smallest possible set of
  CIDRs describing the currently approved boundary (adjacent and nested
  prefixes are merged), independent of the order approvals were granted.
* :meth:`ApprovalLedger.segments` partitions that boundary into minimal CIDRs
  annotated with the exact approvals (and teams) supporting each piece, so an
  area where two approvals only partially overlap remains explainable.

Example:

    >>> ledger = ApprovalLedger()
    >>> event = ledger.grant('netops', '10.0.0.0/23', approval_id='a1')
    >>> ledger.grant('dba', '10.0.1.0/24', approval_id='a2')  # doctest: +ELLIPSIS
    ApprovalEvent(...)
    >>> [str(cidr) for cidr in ledger.compact_cidrs()]
    ['10.0.0.0/23']
    >>> [(str(seg.cidr), seg.teams) for seg in ledger.segments()]
    [('10.0.0.0/24', ('netops',)), ('10.0.1.0/24', ('dba', 'netops'))]
    >>> ledger.revoke('a1')  # doctest: +ELLIPSIS
    ApprovalEvent(...)
    >>> [str(cidr) for cidr in ledger.compact_cidrs()]
    ['10.0.1.0/24']
"""

import json as _json

from .ip import IPAddress, IPNetwork, iprange_to_cidrs
from .ip.sets import IPSet

#: Event kind marking that an approval was granted.
GRANT = 'grant'

#: Event kind marking that a previously granted approval was revoked.
REVOKE = 'revoke'


class Approval(object):
    """A single prefix approval contribution held by a team."""

    __slots__ = ('approval_id', 'team', 'cidr', 'active')

    def __init__(self, approval_id, team, cidr, active=True):
        self.approval_id = approval_id
        self.team = team
        self.cidr = cidr
        self.active = active

    def __repr__(self):
        state = 'active' if self.active else 'revoked'
        return 'Approval(%r, %r, %r, %s)' % (
            self.approval_id,
            self.team,
            str(self.cidr),
            state,
        )

    def __eq__(self, other):
        if not isinstance(other, Approval):
            return NotImplemented
        return (
            self.approval_id == other.approval_id
            and self.team == other.team
            and self.cidr == other.cidr
            and self.active == other.active
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.approval_id, self.team, self.cidr, self.active))


class ApprovalEvent(object):
    """An immutable grant or revocation entry in the replayable event log."""

    __slots__ = ('seq', 'kind', 'approval_id', 'team', 'cidr')

    def __init__(self, seq, kind, approval_id, team=None, cidr=None):
        self.seq = seq
        self.kind = kind
        self.approval_id = approval_id
        self.team = team
        self.cidr = cidr

    def to_dict(self):
        """:return: a JSON-serializable representation of this event."""
        record = {
            'seq': self.seq,
            'kind': self.kind,
            'approval_id': self.approval_id,
        }
        if self.kind == GRANT:
            record['team'] = self.team
            record['cidr'] = str(self.cidr)
        return record

    @classmethod
    def from_dict(cls, record):
        """:return: an event rebuilt from a ``to_dict`` representation."""
        kind = record['kind']
        if kind == GRANT:
            return cls(
                record['seq'],
                kind,
                record['approval_id'],
                team=record['team'],
                cidr=IPNetwork(record['cidr']),
            )
        return cls(record['seq'], kind, record['approval_id'])

    def __repr__(self):
        if self.kind == GRANT:
            return 'ApprovalEvent(seq=%r, kind=%r, approval_id=%r, team=%r, cidr=%r)' % (
                self.seq,
                self.kind,
                self.approval_id,
                self.team,
                str(self.cidr),
            )
        return 'ApprovalEvent(seq=%r, kind=%r, approval_id=%r)' % (
            self.seq,
            self.kind,
            self.approval_id,
        )

    def __eq__(self, other):
        if not isinstance(other, ApprovalEvent):
            return NotImplemented
        return self.to_dict() == other.to_dict()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.seq, self.kind, self.approval_id, self.team, str(self.cidr)))


class Segment(object):
    """A minimal CIDR piece of the boundary with its supporting approvals."""

    __slots__ = ('cidr', 'approval_ids', 'teams')

    def __init__(self, cidr, approval_ids, teams):
        self.cidr = cidr
        self.approval_ids = approval_ids
        self.teams = teams

    def __repr__(self):
        return 'Segment(%r, %r, %r)' % (
            str(self.cidr),
            self.approval_ids,
            self.teams,
        )

    def __eq__(self, other):
        if not isinstance(other, Segment):
            return NotImplemented
        return (
            self.cidr == other.cidr
            and self.approval_ids == other.approval_ids
            and self.teams == other.teams
        )

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.cidr, self.approval_ids, self.teams))


class ApprovalLedger(object):
    """
    A replayable log of prefix approvals grouped by team.

    State is derived exclusively from the ordered event log returned by
    :attr:`events`.  :meth:`replay`, :meth:`from_list` and :meth:`from_json`
    rebuild an identical ledger without any other input.
    """

    def __init__(self):
        self._approvals = {}
        self._events = []
        self._counter = 0

    # -- mutation ---------------------------------------------------------

    def grant(self, team, cidr, approval_id=None):
        """
        Record an approval of ``cidr`` by ``team``.

        :param team: identifier of the approving team.
        :param cidr: an IP network or anything :class:`IPNetwork` accepts.
        :param approval_id: optional explicit, unique identifier. When
            omitted a stable ``aN`` identifier is generated.

        :return: the recorded :class:`ApprovalEvent`.
        """
        if not isinstance(team, str) or not team:
            raise ValueError('team must be a non-empty string')
        network = cidr if isinstance(cidr, IPNetwork) else IPNetwork(cidr)
        if approval_id is None:
            self._counter += 1
            approval_id = 'a%d' % self._counter
        if approval_id in self._approvals:
            raise ValueError('approval_id %r is already in use' % approval_id)
        self._counter = max(self._counter, _numeric_suffix(approval_id))
        event = self._append(GRANT, approval_id, team=team, cidr=network)
        self._approvals[approval_id] = Approval(approval_id, team, network, active=True)
        return event

    def revoke(self, approval_id):
        """
        Revoke a single approval contribution.

        Only the named approval is deactivated; every other approval keeps
        contributing.  Revoking an unknown identifier raises :class:`KeyError`,
        while revoking an already revoked (or previously replayed) approval is
        an idempotent no-op that is still written to the log, so duplicated or
        replayed revocation records cannot corrupt the ledger.

        :param approval_id: identifier of the approval to revoke.

        :return: the recorded :class:`ApprovalEvent`.
        """
        approval = self._approvals.get(approval_id)
        if approval is None:
            raise KeyError(approval_id)
        event = self._append(REVOKE, approval_id)
        approval.active = False
        return event

    def _append(self, kind, approval_id, team=None, cidr=None):
        event = ApprovalEvent(len(self._events), kind, approval_id, team=team, cidr=cidr)
        self._events.append(event)
        return event

    # -- replay / serialization ------------------------------------------

    @classmethod
    def replay(cls, events):
        """
        Rebuild a ledger by replaying grant/revoke events in order.

        :param events: an iterable of :class:`ApprovalEvent` objects or
            ``dict`` records as produced by :meth:`to_list`.

        :return: a new :class:`ApprovalLedger` with identical state.
        """
        ledger = cls()
        for event in events:
            if isinstance(event, ApprovalEvent):
                kind = event.kind
                approval_id = event.approval_id
                if kind == GRANT:
                    ledger.grant(event.team, event.cidr, approval_id=approval_id)
                else:
                    ledger.revoke(approval_id)
            else:
                kind = event['kind']
                approval_id = event['approval_id']
                if kind == GRANT:
                    ledger.grant(event['team'], event['cidr'], approval_id=approval_id)
                else:
                    ledger.revoke(approval_id)
        return ledger

    @classmethod
    def from_list(cls, records):
        """:return: a ledger replayed from ``to_dict`` style records."""
        return cls.replay(records)

    def to_list(self):
        """:return: the event log as JSON-serializable dictionaries."""
        return [event.to_dict() for event in self._events]

    @classmethod
    def from_json(cls, data):
        """:return: a ledger replayed from a JSON string or parsed value."""
        records = _json.loads(data) if isinstance(data, str) else data
        return cls.replay(records)

    def to_json(self, **kwargs):
        """:return: the event log serialized as a JSON string."""
        kwargs.setdefault('sort_keys', True)
        return _json.dumps(self.to_list(), **kwargs)

    # -- introspection ----------------------------------------------------

    @property
    def events(self):
        """:return: a tuple of all recorded :class:`ApprovalEvent` entries."""
        return tuple(self._events)

    def approvals(self, active_only=True):
        """
        :return: approvals sorted by identifier, optionally only active ones.
        """
        candidates = self._approvals.values()
        if active_only:
            candidates = (approval for approval in candidates if approval.active)
        return sorted(candidates, key=lambda approval: approval.approval_id)

    def boundary_set(self):
        """:return: an :class:`IPSet` of every currently approved address."""
        return IPSet(approval.cidr for approval in self.approvals())

    def compact_cidrs(self):
        """
        :return: the minimal list of :class:`IPNetwork` objects describing the
            approved boundary.  Nested prefixes are absorbed and adjacent
            prefixes merged; the result depends only on the active approvals,
            not on the order they were granted.
        """
        return self.boundary_set().iter_cidrs()

    def __contains__(self, addr):
        address = addr if isinstance(addr, IPAddress) else IPAddress(addr)
        return address in self.boundary_set()

    def explain(self, addr):
        """
        :return: a tuple of active :class:`Approval` objects whose prefix
            contains ``addr``, sorted by approval identifier.
        """
        address = addr if isinstance(addr, IPAddress) else IPAddress(addr)
        supporters = (
            approval
            for approval in self.approvals()
            if address in approval.cidr
        )
        return tuple(sorted(supporters, key=lambda approval: approval.approval_id))

    def segments(self):
        """
        Partition the approved boundary into minimal CIDRs, each annotated
        with the approvals and teams supporting it.

        The partition is derived solely from approval prefix boundaries, so
        identically approved ledgers produce identical segments regardless of
        grant order.  Adjacent pieces with the same supporters are merged,
        while pieces whose supporters differ are never merged even when they
        could form a larger CIDR, keeping provenance explainable.

        :return: a list of :class:`Segment` objects sorted by network address.
        """
        result = []
        active = self.approvals()
        for version in sorted({approval.cidr.version for approval in active}):
            result.extend(_segments_for_version(
                [approval for approval in active if approval.cidr.version == version]
            ))
        return result

    def __eq__(self, other):
        if not isinstance(other, ApprovalLedger):
            return NotImplemented
        return self.to_list() == other.to_list()

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __repr__(self):
        return 'ApprovalLedger(events=%d, active_approvals=%d)' % (
            len(self._events),
            len(self.approvals()),
        )


def _numeric_suffix(approval_id):
    digits = ''
    for char in reversed(approval_id):
        if char.isdigit():
            digits = char + digits
        else:
            break
    return int(digits) if digits else 0


def _segments_for_version(approvals):
    cuts = set()
    for approval in approvals:
        cuts.add(approval.cidr.first)
        cuts.add(approval.cidr.last + 1)

    homogeneous_ranges = []
    points = sorted(cuts)
    for start, end_exclusive in zip(points, points[1:]):
        end = end_exclusive - 1
        support = frozenset(
            approval.approval_id
            for approval in approvals
            if approval.cidr.first <= start and end <= approval.cidr.last
        )
        if support:
            homogeneous_ranges.append((start, end, support))

    merged_ranges = []
    for start, end, support in homogeneous_ranges:
        if (
            merged_ranges
            and merged_ranges[-1][1] + 1 == start
            and merged_ranges[-1][2] == support
        ):
            previous_start, _, _ = merged_ranges[-1]
            merged_ranges[-1] = (previous_start, end, support)
        else:
            merged_ranges.append((start, end, support))

    by_id = {approval.approval_id: approval for approval in approvals}
    segments = []
    for start, end, support in merged_ranges:
        version = approvals[0].cidr.version
        networks = iprange_to_cidrs(
            IPAddress(start, version=version),
            IPAddress(end, version=version),
        )
        approval_ids = tuple(sorted(support))
        teams = tuple(sorted({by_id[item].team for item in approval_ids}))
        for network in networks:
            segments.append(Segment(network, approval_ids, teams))
    return segments
