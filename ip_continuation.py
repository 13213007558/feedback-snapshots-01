"""Verifiable continuation contract for paging large IP address sets.

An asset-management caller pages through the union of IPv4/IPv6 networks
held in a ``netaddr.IPSet`` with a fixed per-page budget.  The set may be
reorganized (merged, split, rebuilt in any order) between requests; such
reorganization must not invalidate an in-flight continuation token, while
any update that truly changes membership must fail loudly instead of
silently skipping or repeating addresses.

Contract
--------
1. A continuation token is the pair ``(fingerprint, cursor)``:

   - ``fingerprint`` commits to the *address membership* of the set: the
     SHA-256 of the canonical, fully merged CIDR list keyed by
     ``(version, first, last)``.  Two sets with identical membership
     always share a fingerprint, however they were built or compressed.
   - ``cursor`` is the ``(version, integer value)`` of the last address
     delivered, i.e. a pure position in the global order
     ``(version, value)`` with IPv4 sorting before IPv6.

2. Reorganization that preserves membership (CIDR merge/split, different
   insertion order, equivalent compression) yields the same fingerprint,
   so an old token resumes at exactly the next address: no skip, no
   duplicate.

3. Any update that adds or removes even a single address changes the
   fingerprint, and ``page()`` raises :class:`ContinuationInvalidated`.
   Stale tokens never silently continue.

4. Bounded reads: ``page(limit=n)`` materializes at most ``n`` addresses.
   Skipping over whole networks is O(#networks) integer arithmetic; a
   huge prefix such as a /64 is never expanded.
"""

import base64
import hashlib
import json

from netaddr import IPAddress, IPSet

__all__ = [
    "ContinuationInvalidated",
    "NetaddrEnumerator",
    "AddressPager",
    "membership_fingerprint",
]

_TOKEN_VERSION = 1


class ContinuationInvalidated(Exception):
    """Raised when a token's fingerprint no longer matches the set."""


def _canonical_networks(ipset):
    """Return the merged CIDR list in a deterministic global order."""
    return sorted(ipset.iter_cidrs(), key=lambda net: (net.version, net.first))


def membership_fingerprint(ipset):
    """Fingerprint of the address membership, not the representation."""
    digest = hashlib.sha256()
    for net in _canonical_networks(ipset):
        digest.update(f"{net.version}:{net.first}:{net.last};".encode("ascii"))
    return digest.hexdigest()


def _encode_token(fingerprint, cursor):
    payload = {"v": _TOKEN_VERSION, "fp": fingerprint, "cur": list(cursor)}
    raw = json.dumps(payload, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_token(token):
    try:
        payload = json.loads(base64.urlsafe_b64decode(token.encode("ascii")))
    except Exception as exc:
        raise ValueError(f"malformed continuation token: {exc}") from exc
    if payload.get("v") != _TOKEN_VERSION:
        raise ValueError("unsupported continuation token version")
    version, value = payload["cur"]
    return payload["fp"], (int(version), int(value))


class NetaddrEnumerator:
    """Materializes at most ``limit`` consecutive addresses of a network."""

    def enumerate(self, network, first, limit):
        last = min(network.last, first + limit - 1)
        for value in range(first, last + 1):
            yield IPAddress(value, version=network.version)


class AddressPager:
    """Pages an :class:`netaddr.IPSet` under the continuation contract.

    ``enumerator`` is injectable so tests can substitute a test double
    that records how many addresses were actually materialized.
    """

    def __init__(self, ipset, enumerator=None):
        if not isinstance(ipset, IPSet):
            raise TypeError("AddressPager expects a netaddr.IPSet")
        self._ipset = ipset
        self._enumerator = enumerator or NetaddrEnumerator()

    @property
    def fingerprint(self):
        return membership_fingerprint(self._ipset)

    def page(self, limit, token=None):
        """Return ``(addresses, next_token)``; ``next_token`` is None at EOF.

        Raises :class:`ContinuationInvalidated` if ``token`` was issued
        for a set with different membership.
        """
        if limit < 1:
            raise ValueError("limit must be >= 1")
        fingerprint = self.fingerprint
        cursor = (-1, -1)  # before every (version, value)
        if token is not None:
            token_fp, cursor = _decode_token(token)
            if token_fp != fingerprint:
                raise ContinuationInvalidated(
                    "set membership changed since token was issued"
                )

        items = []
        for net in _canonical_networks(self._ipset):
            if net.version < cursor[0] or (
                net.version == cursor[0] and net.last <= cursor[1]
            ):
                continue  # whole network already delivered: pure arithmetic
            first = net.first
            if net.version == cursor[0]:
                first = max(first, cursor[1] + 1)
            remaining = limit - len(items)
            for address in self._enumerator.enumerate(net, first, remaining):
                items.append(address)
            if len(items) == limit:
                break

        next_token = None
        if items and self._has_more(items[-1]):
            next_token = _encode_token(
                fingerprint, (items[-1].version, int(items[-1]))
            )
        return items, next_token

    def _has_more(self, last_address):
        """O(#networks) check for any address beyond ``last_address``."""
        marker = (last_address.version, int(last_address))
        return any(
            (net.version, net.last) > marker for net in _canonical_networks(self._ipset)
        )
