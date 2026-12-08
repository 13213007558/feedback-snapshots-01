"""Thread-safe in-memory double of the small Redis surface used by the
migration coordinator.

It is *not* a general Redis re-implementation. It covers exactly the commands
the coordination layer and the demo worker rely on (hashes, sorted sets,
lists, plain keys and an atomic SET-NX fence), keeps two instances fully
isolated, and honours sorted-set ordering and TTL expiry closely enough to
drive an end-to-end migration without a real server.

In production this module is unused: the coordinator receives ordinary
``redis.Redis`` clients connected to two genuine servers.
"""

from __future__ import annotations

import heapq
import threading
import time
from typing import Any


class _ZSet:
    """Sorted set holding one float score per member, insertion order breaks ties."""

    def __init__(self) -> None:
        self.members: dict[bytes, float] = {}
        self.order: dict[bytes, int] = {}
        self._counter = 0

    def add(self, member: bytes, score: float) -> int:
        added = 0 if member in self.members else 1
        if added:
            self.order[member] = self._counter
            self._counter += 1
        self.members[member] = float(score)
        return added

    def rem(self, *members: bytes) -> int:
        removed = 0
        for member in members:
            if member in self.members:
                del self.members[member]
                self.order.pop(member, None)
                removed += 1
        return removed

    def _sorted(self) -> list[tuple[bytes, float]]:
        return sorted(self.members.items(), key=lambda item: (item[1], self.order[item[0]]))

    def range_by_score(self, lo: float, hi: float, start: int = 0, num: int | None = None) -> list[bytes]:
        picked = [member for member, score in self._sorted() if lo <= score <= hi]
        if num is None:
            return picked[start:]
        return picked[start : start + num]

    def score(self, member: bytes) -> float | None:
        return self.members.get(member)

    def card(self) -> int:
        return len(self.members)

    def rem_range_by_score(self, lo: float, hi: float) -> int:
        doomed = [member for member, score in self.members.items() if lo <= score <= hi]
        for member in doomed:
            del self.members[member]
            self.order.pop(member, None)
        return len(doomed)


class MemoryRedis:
    """Minimal thread-safe Redis stand-in with an isolated keyspace."""

    def __init__(self, name: str = 'mem') -> None:
        self.name = name
        self._lock = threading.RLock()
        self._strings: dict[bytes, bytes] = {}
        self._hashes: dict[bytes, dict[bytes, bytes]] = {}
        self._zsets: dict[bytes, _ZSet] = {}
        self._lists: dict[bytes, list[bytes]] = {}
        self._sets: dict[bytes, set[bytes]] = {}
        self._expiry: dict[bytes, float] = {}
        self._ttl_heap: list[tuple[float, int, bytes]] = []
        self._ttl_counter = 0

    # -- internal helpers -------------------------------------------------
    def _expired(self, key: bytes, now: float | None = None) -> bool:
        deadline = self._expiry.get(key)
        if deadline is None:
            return False
        if now is None:
            now = time.time()
        if deadline > now:
            return False
        self._delete_raw(key)
        return True

    def _delete_raw(self, key: bytes) -> None:
        self._strings.pop(key, None)
        self._hashes.pop(key, None)
        self._zsets.pop(key, None)
        self._lists.pop(key, None)
        self._sets.pop(key, None)
        self._expiry.pop(key, None)

    def _set_ttl(self, key: bytes, seconds: float | None) -> None:
        if seconds is None:
            self._expiry.pop(key, None)
            return
        self._ttl_counter += 1
        deadline = time.time() + seconds
        self._expiry[key] = deadline
        heapq.heappush(self._ttl_heap, (deadline, self._ttl_counter, key))

    def run_expiry(self) -> int:
        """Explicitly purge keys whose TTL elapsed; returns count removed."""
        now = time.time()
        removed = 0
        while self._ttl_heap and self._ttl_heap[0][0] <= now:
            _, _, key = heapq.heappop(self._ttl_heap)
            if self._expiry.get(key) is not None and self._expiry[key] <= now:
                self._delete_raw(key)
                removed += 1
        return removed

    # -- plain keys -------------------------------------------------------
    def set(self, key: str, value: bytes, ex: float | None = None, nx: bool = False) -> bool:
        kb = key.encode() if isinstance(key, str) else key
        vb = value if isinstance(value, bytes) else str(value).encode()
        with self._lock:
            if nx and (kb in self._strings) and not self._expired(kb):
                return False
            self._strings[kb] = vb
            self._set_ttl(kb, ex)
            return True

    def get(self, key: str) -> bytes | None:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return None
            return self._strings.get(kb)

    def delete(self, *keys: str) -> int:
        with self._lock:
            removed = 0
            for key in keys:
                kb = key.encode() if isinstance(key, str) else key
                if kb in self._strings or kb in self._hashes or kb in self._zsets or kb in self._lists or kb in self._sets:
                    self._delete_raw(kb)
                    removed += 1
            return removed

    def exists(self, key: str) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            return int(
                kb in self._strings or kb in self._hashes or kb in self._zsets or kb in self._lists or kb in self._sets
            )

    def dbsize(self) -> int:
        with self._lock:
            for key in list(self._expiry):
                self._expired(key)
            return len(self._strings) + len(self._hashes) + len(self._zsets) + len(self._lists) + len(self._sets)

    def flushdb(self) -> bool:
        with self._lock:
            self._strings.clear()
            self._hashes.clear()
            self._zsets.clear()
            self._lists.clear()
            self._sets.clear()
            self._expiry.clear()
            self._ttl_heap.clear()
            self._ttl_counter = 0
            return True

    def scan_iter(self, match: str | None = None):
        import fnmatch

        with self._lock:
            for key in list(self._strings) + list(self._hashes) + list(self._zsets) + list(self._lists) + list(self._sets):
                if self._expired(key):
                    continue
                decoded = key.decode()
                if match is None or fnmatch.fnmatchcase(decoded, match):
                    yield decoded

    # -- hashes -----------------------------------------------------------
    def hset(self, key: str, field: str | None = None, value: bytes | None = None, mapping: dict | None = None) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            table = self._hashes.setdefault(kb, {})
            added = 0
            items: list[tuple[Any, Any]] = []
            if mapping is not None:
                items.extend(mapping.items())
            if field is not None:
                items.append((field, value))
            for f, v in items:
                fb = f.encode() if isinstance(f, str) else f
                vb = v if isinstance(v, bytes) else str(v).encode()
                if fb not in table:
                    added += 1
                table[fb] = vb
            return added

    def hget(self, key: str, field: str) -> bytes | None:
        kb = key.encode() if isinstance(key, str) else key
        fb = field.encode() if isinstance(field, str) else field
        with self._lock:
            if self._expired(kb):
                return None
            return self._hashes.get(kb, {}).get(fb)

    def hgetall(self, key: str) -> dict[bytes, bytes]:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return {}
            return dict(self._hashes.get(kb, {}))

    def hdel(self, key: str, *fields: str) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            table = self._hashes.get(kb)
            if not table:
                return 0
            removed = 0
            for field in fields:
                fb = field.encode() if isinstance(field, str) else field
                if table.pop(fb, None) is not None:
                    removed += 1
            return removed

    # -- sorted sets ------------------------------------------------------
    def zadd(self, key: str, mapping: dict, nx: bool = False, xx: bool = False) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            zset = self._zsets.setdefault(kb, _ZSet())
            changes = 0
            for member, score in mapping.items():
                mb = member.encode() if isinstance(member, str) else member
                exists = mb in zset.members
                if nx and exists:
                    continue
                if xx and not exists:
                    continue
                changes += zset.add(mb, score)
            return changes

    def zscore(self, key: str, member: str) -> float | None:
        kb = key.encode() if isinstance(key, str) else key
        mb = member.encode() if isinstance(member, str) else member
        with self._lock:
            if self._expired(kb):
                return None
            return self._zsets.get(kb).score(mb) if kb in self._zsets else None

    def zrangebyscore(self, key: str, lo, hi, start: int = 0, num: int | None = None) -> list[bytes]:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb) or kb not in self._zsets:
                return []
            lo = float('-inf') if lo == '-inf' else float(lo)
            hi = float('inf') if hi == '+inf' else float(hi)
            return self._zsets[kb].range_by_score(lo, hi, start=start, num=num)

    def zrange(self, key: str, start: int, end: int, desc: bool = False) -> list[bytes]:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb) or kb not in self._zsets:
                return []
            ordered = [member for member, _ in self._zsets[kb]._sorted()]
            if desc:
                ordered.reverse()
            if end == -1:
                end = len(ordered) - 1
            return ordered[start : end + 1]

    def zrem(self, key: str, *members: str) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb) or kb not in self._zsets:
                return 0
            encoded = [m.encode() if isinstance(m, str) else m for m in members]
            return self._zsets[kb].rem(*encoded)

    def zcard(self, key: str) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return 0
            return self._zsets[kb].card() if kb in self._zsets else 0

    def zremrangebyscore(self, key: str, lo, hi) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb) or kb not in self._zsets:
                return 0
            lo = float('-inf') if lo == '-inf' else float(lo)
            hi = float('inf') if hi == '+inf' else float(hi)
            return self._zsets[kb].rem_range_by_score(lo, hi)

    # -- lists (queue semantics) -----------------------------------------
    def rpush(self, key: str, *values) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            bucket = self._lists.setdefault(kb, [])
            for value in values:
                bucket.append(value if isinstance(value, bytes) else str(value).encode())
            return len(bucket)

    def lpush(self, key: str, *values) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            bucket = self._lists.setdefault(kb, [])
            for value in reversed(list(values)):
                bucket.insert(0, value if isinstance(value, bytes) else str(value).encode())
            return len(bucket)

    def lpop(self, key: str) -> bytes | None:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return None
            bucket = self._lists.get(kb)
            if not bucket:
                return None
            return bucket.pop(0)

    def rpop(self, key: str) -> bytes | None:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return None
            bucket = self._lists.get(kb)
            if not bucket:
                return None
            return bucket.pop()

    def llen(self, key: str) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return 0
            return len(self._lists.get(kb, []))

    # -- sets -------------------------------------------------------------
    def sadd(self, key: str, *members) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            self._expired(kb)
            bucket = self._sets.setdefault(kb, set())
            added = 0
            for member in members:
                mb = member.encode() if isinstance(member, str) else member
                if mb not in bucket:
                    bucket.add(mb)
                    added += 1
            return added

    def srem(self, key: str, *members) -> int:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            bucket = self._sets.get(kb)
            if not bucket:
                return 0
            removed = 0
            for member in members:
                mb = member.encode() if isinstance(member, str) else member
                if mb in bucket:
                    bucket.discard(mb)
                    removed += 1
            return removed

    def smembers(self, key: str) -> set[bytes]:
        kb = key.encode() if isinstance(key, str) else key
        with self._lock:
            if self._expired(kb):
                return set()
            return set(self._sets.get(kb, set()))

    # -- pub/sub stand-in -------------------------------------------------
    def publish(self, channel: str, message: bytes) -> int:
        # The coordinator does not depend on pub/sub for correctness; provided
        # for API compatibility so monitoring hooks do not crash on the double.
        return 0

    def close(self) -> None:
        return None

    def pipeline(self, transaction: bool = True):
        return _Pipeline(self)


class _Pipeline:
    """Buffered command pipeline.

    Real Redis pipelines batch commands; for the in-memory double each command
    executes immediately under the store lock, which is strictly stronger
    (fully serial) than a networked pipeline. The context-manager and execute
    surface matches redis-py so the coordinator code is identical.
    """

    def __init__(self, store: MemoryRedis) -> None:
        self._store = store
        self._results: list[Any] = []

    def __enter__(self) -> '_Pipeline':
        return self

    def __exit__(self, *exc) -> None:
        return None

    def execute(self) -> list[Any]:
        results = self._results
        self._results = []
        return results

    def _buffer(self, name: str, *args, **kwargs):
        result = getattr(self._store, name)(*args, **kwargs)
        self._results.append(result)
        return self

    def zadd(self, *a, **k):
        return self._buffer('zadd', *a, **k)

    def zrem(self, *a, **k):
        return self._buffer('zrem', *a, **k)

    def hset(self, *a, **k):
        return self._buffer('hset', *a, **k)

    def hdel(self, *a, **k):
        return self._buffer('hdel', *a, **k)

    def rpush(self, *a, **k):
        return self._buffer('rpush', *a, **k)

    def sadd(self, *a, **k):
        return self._buffer('sadd', *a, **k)

    def srem(self, *a, **k):
        return self._buffer('srem', *a, **k)

    def delete(self, *a, **k):
        return self._buffer('delete', *a, **k)

    def set(self, *a, **k):
        return self._buffer('set', *a, **k)
