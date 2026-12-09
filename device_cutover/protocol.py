"""Wire protocol, Lua fencing scripts and change value objects.

The protocol is deliberately small: every mutation of a registration field is
one atomic Lua call on the authoritative deployment that

1. rejects the call while that deployment is fenced as the outgoing authority,
2. deduplicates retries through a per-change idempotency marker,
3. assigns the next per-field fencing version,
4. applies the value together with the field's *absolute* expiry deadline
   (``HPEXPIREAT``) or clears the field TTL (``HPERSIST``), and
5. records the version in the per-field metadata hash.

The replica side runs the same state transition but only when the carried
version is strictly newer than the metadata high-water mark, so delayed or
replayed copies -- including a snapshot copy applied after a field crossed
its expiry instant -- can never resurrect a dead field or roll a deadline
backwards.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Optional

#: Mutation kinds.  Every ``set`` carries the complete intended lifetime so an
#: update can never inherit a previous (possibly stale) field deadline.
ACTION_SET = "set"
ACTION_EXPIRE = "expire"
ACTION_PERSIST = "persist"
ACTION_DELETE = "delete"

#: Script result codes (first element of the returned list).
CHANGE_APPLIED = 0
CHANGE_DUPLICATE = 1
CHANGE_STALE = 2
CHANGE_FENCED = -1

#: Default lifetime of idempotency markers.  It only has to cover the retry
#: window of a partially observed write; markers are tiny strings.
DEFAULT_IDEMPOTENCY_TTL_MS = 60 * 60 * 1000

#: Lua is embedded as plain text and sent with EVAL (redis-py caches the SHA
#: internally through ``eval`` on the client?  We use ``eval`` directly which
#: works on every Redis version and keeps the drill independent of script
#: cache state across the two independent deployments).
AUTHORITY_SCRIPT = """
local data = KEYS[1]
local meta = KEYS[2]
local idkey = KEYS[3]
local fkey = KEYS[4]
local field = ARGV[1]
local value = ARGV[2]
local action = ARGV[3]
local pxat = ARGV[4]
local cid = ARGV[5]
local idem_ttl = tonumber(ARGV[6])

if redis.call('EXISTS', fkey) == 1 then
    return {-1, 0}
end

local duplicate = redis.call('GET', idkey)
if duplicate then
    return {1, tonumber(duplicate)}
end

local current = tonumber(redis.call('HGET', meta, field) or '0')
local version = current + 1

if action == 'delete' then
    redis.call('HDEL', data, field)
elseif action == 'set' then
    redis.call('HSET', data, field, value)
    if pxat ~= '' then
        redis.call('HPEXPIREAT', data, tonumber(pxat), 'FIELDS', 1, field)
    else
        redis.call('HPERSIST', data, field)
    end
elseif action == 'expire' then
    redis.call('HPEXPIREAT', data, tonumber(pxat), 'FIELDS', 1, field)
elseif action == 'persist' then
    redis.call('HPERSIST', data, field)
else
    return {-2, 0}
end

redis.call('HSET', meta, field, version)
redis.call('SET', idkey, tostring(version), 'PX', idem_ttl)
return {0, version}
"""

REPLICA_SCRIPT = """
local data = KEYS[1]
local meta = KEYS[2]
local idkey = KEYS[3]
local field = ARGV[1]
local value = ARGV[2]
local action = ARGV[3]
local pxat = ARGV[4]
local version = tonumber(ARGV[5])
local cid = ARGV[6]
local idem_ttl = tonumber(ARGV[7])

local duplicate = redis.call('GET', idkey)
if duplicate then
    return {1, tonumber(duplicate)}
end

local current = tonumber(redis.call('HGET', meta, field) or '0')
if version <= current then
    return {2, current}
end

if action == 'delete' then
    redis.call('HDEL', data, field)
elseif action == 'set' then
    redis.call('HSET', data, field, value)
    if pxat ~= '' then
        redis.call('HPEXPIREAT', data, tonumber(pxat), 'FIELDS', 1, field)
    else
        redis.call('HPERSIST', data, field)
    end
elseif action == 'expire' then
    redis.call('HPEXPIREAT', data, tonumber(pxat), 'FIELDS', 1, field)
elseif action == 'persist' then
    redis.call('HPERSIST', data, field)
else
    return {-2, current}
end

redis.call('HSET', meta, field, version)
redis.call('SET', idkey, tostring(version), 'PX', idem_ttl)
return {0, version}
"""


def now_ms() -> int:
    """Current Unix time in milliseconds (absolute deadline base)."""
    return int(time.time() * 1000)


def new_change_id() -> str:
    return uuid.uuid4().hex


@dataclass(frozen=True, slots=True)
class Change:
    """One accepted-or-proposed per-field mutation.

    ``pxat_ms`` is the *absolute* expiry instant for short-lived fields and
    ``None`` for long-lived fields.  Computing it once at operation creation
    means retries and cross-instance replication all express the same deadline
    instead of re-deriving a relative TTL at apply time.
    """

    field: str
    action: str = ACTION_SET
    value: bytes | str | None = None
    pxat_ms: Optional[int] = None
    change_id: str | None = None
    idem_ttl_ms: int = DEFAULT_IDEMPOTENCY_TTL_MS

    def __post_init__(self) -> None:
        if self.action not in (
            ACTION_SET,
            ACTION_EXPIRE,
            ACTION_PERSIST,
            ACTION_DELETE,
        ):
            raise ValueError(f"unknown action {self.action!r}")
        if self.action in (ACTION_SET, ACTION_EXPIRE) and self.pxat_ms is not None:
            if self.pxat_ms <= 0:
                raise ValueError("pxat_ms must be a positive absolute timestamp")
        if self.change_id is None:
            object.__setattr__(self, "change_id", new_change_id())

    @classmethod
    def set_field(
        cls,
        field: str,
        value: bytes | str,
        *,
        ttl_ms: int | None = None,
        pxat_ms: int | None = None,
        change_id: str | None = None,
        idem_ttl_ms: int = DEFAULT_IDEMPOTENCY_TTL_MS,
    ) -> "Change":
        """Build a ``set`` change with either a relative ``ttl_ms`` or an
        explicit absolute ``pxat_ms``.  ``ttl_ms=None`` means long-lived."""
        if pxat_ms is None and ttl_ms is not None:
            if ttl_ms <= 0:
                raise ValueError("ttl_ms must be positive")
            pxat_ms = now_ms() + int(ttl_ms)
        return cls(
            field=field,
            action=ACTION_SET,
            value=value,
            pxat_ms=pxat_ms,
            change_id=change_id,
            idem_ttl_ms=idem_ttl_ms,
        )

    @classmethod
    def extend(
        cls,
        field: str,
        *,
        ttl_ms: int | None = None,
        pxat_ms: int | None = None,
        change_id: str | None = None,
    ) -> "Change":
        """Extend (or set) a field's expiry without changing its value."""
        if pxat_ms is None:
            if ttl_ms is None:
                raise ValueError("extend requires ttl_ms or pxat_ms")
            pxat_ms = now_ms() + int(ttl_ms)
        return cls(
            field=field,
            action=ACTION_EXPIRE,
            value=None,
            pxat_ms=pxat_ms,
            change_id=change_id,
        )

    @classmethod
    def persist(cls, field: str, *, change_id: str | None = None) -> "Change":
        return cls(field=field, action=ACTION_PERSIST, value=None, change_id=change_id)

    @classmethod
    def delete(cls, field: str, *, change_id: str | None = None) -> "Change":
        return cls(field=field, action=ACTION_DELETE, value=None, change_id=change_id)

    def authority_argv(self) -> list[bytes | str | int]:
        value = b"" if self.value is None else self.value
        if isinstance(value, str):
            value = value.encode("utf-8")
        return [
            self.field,
            value,
            self.action,
            "" if self.pxat_ms is None else str(self.pxat_ms),
            self.change_id,
            self.idem_ttl_ms,
        ]

    def replica_argv(self, version: int) -> list[bytes | str | int]:
        value = b"" if self.value is None else self.value
        if isinstance(value, str):
            value = value.encode("utf-8")
        return [
            self.field,
            value,
            self.action,
            "" if self.pxat_ms is None else str(self.pxat_ms),
            int(version),
            self.change_id,
            self.idem_ttl_ms,
        ]


@dataclass(frozen=True, slots=True)
class Receipt:
    """Result of an accepted authority mutation."""

    field: str
    version: int
    change_id: str
    side: str
    duplicate: bool = False
    fenced_redirects: int = 0

    @property
    def ok(self) -> bool:
        return self.version > 0
