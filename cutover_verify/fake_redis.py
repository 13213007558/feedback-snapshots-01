"""Minimal in-process Redis double used only for local validation.

It implements the redis-py surface exercised by RQ's Group/Queue/Job paths
and by t37_group_cutover.py (hashes, sets, lists, strings, pipelining and
DUMP/RESTORE). It is NOT a Redis implementation: timing/P99 evidence must be
collected against the real two-Redis lab topology via run_lab.sh.
"""

from __future__ import annotations

import pickle
import threading
import time
from typing import Any


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode()
    if isinstance(value, str):
        return value
    return str(value)


def _encode(value: Any) -> bytes:
    """Emulate redis-py's default encoder (decode_responses=False)."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode('utf-8')
    return str(value).encode('utf-8')


class _Store:
    def __init__(self):
        self.lock = threading.RLock()
        self.hashes: dict[str, dict[str, str]] = {}
        self.sets: dict[str, set[str]] = {}
        self.lists: dict[str, list[str]] = {}
        self.strings: dict[str, str] = {}
        self.zsets: dict[str, dict[str, float]] = {}
        self.streams: dict[str, list[tuple[bytes, dict[bytes, bytes]]]] = {}
        self.ttl_ms: dict[str, int] = {}  # absolute expiry deadline on monotonic clock

    def _expired(self, key: str) -> bool:
        deadline = self.ttl_ms.get(key)
        if deadline is None:
            return False
        if time.monotonic() * 1000 >= deadline:
            self._erase(key)
            return True
        return False

    def _erase(self, key: str) -> None:
        self.hashes.pop(key, None)
        self.sets.pop(key, None)
        self.lists.pop(key, None)
        self.strings.pop(key, None)
        self.zsets.pop(key, None)
        self.streams.pop(key, None)
        self.ttl_ms.pop(key, None)

    def flushdb(self) -> None:
        self.hashes.clear()
        self.sets.clear()
        self.lists.clear()
        self.strings.clear()
        self.zsets.clear()
        self.streams.clear()
        self.ttl_ms.clear()


class FakePipeline:
    def __init__(self, client: FakeRedis, transaction: bool = True):
        self.client = client
        self.store = client.store
        self.transaction = transaction
        self.records: list[tuple[str, tuple, dict]] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def __getattr__(self, name: str):
        def record(*args, **kwargs):
            self.records.append((name, args, kwargs))
            return self

        return record

    def execute(self):
        results = []
        with self.store.lock:
            for name, args, kwargs in self.records:
                results.append(self.client._dispatch(name, args, kwargs, pipeline=True))
        self.records.clear()
        return results

    def reset(self):
        self.records.clear()


class FakeRedis:
    """Thread-safe in-process Redis client with redis-py-compatible method names."""

    def __init__(self, store: _Store | None = None, **kwargs):
        self.store = store or _Store()
        self.connection_pool = type('Pool', (), {'connection_kwargs': {'host': 'fake', 'port': 0, 'db': 0}})()
        self._kwargs = kwargs

    def pipeline(self, transaction: bool = True, shard_hint=None):
        return FakePipeline(self, transaction=transaction)

    def __getattr__(self, name: str):
        if name.startswith('_'):
            raise AttributeError(name)

        def call(*args, **kwargs):
            return self._dispatch(name, args, kwargs)

        return call

    def ping(self):
        return True

    def dbsize(self):
        with self.store.lock:
            return (
                len(self.store.hashes)
                + len(self.store.sets)
                + len(self.store.lists)
                + len(self.store.strings)
                + len(self.store.zsets)
                + len(self.store.streams)
            )

    def info(self, section=None):
        return {'redis_version': '7.4.0', 'redis_mode': 'standalone', 'process_id': 1}

    def flushdb(self):
        with self.store.lock:
            self.store.flushdb()
        return True

    # ---- dispatch -------------------------------------------------------
    def _dispatch(self, name: str, args: tuple, kwargs: dict, pipeline: bool = False):
        handler = getattr(self, f'_cmd_{name}', None)
        if handler is None:
            raise NotImplementedError(f'FakeRedis does not implement {name}: args={args!r}')
        with self.store.lock if not pipeline else _NullLock():
            return handler(*args, **kwargs)

    # ---- strings --------------------------------------------------------
    def _cmd_set(self, key, value, ex=None, px=None, nx=False, xx=False, keepttl=False, **_):
        key, value = _text(key), _text(value)
        store = self.store
        if nx and self._exists(key):
            return False
        if xx and not self._exists(key):
            return False
        store.strings[key] = value
        for container in (store.hashes, store.sets, store.lists, store.zsets):
            container.pop(key, None)
        if ex is not None:
            store.ttl_ms[key] = time.monotonic() * 1000 + int(ex) * 1000
        elif px is not None:
            store.ttl_ms[key] = time.monotonic() * 1000 + int(px)
        elif not keepttl:
            store.ttl_ms.pop(key, None)
        return True

    def _cmd_get(self, key):
        key = _text(key)
        if self.store._expired(key):
            return None
        value = self.store.strings.get(key)
        return None if value is None else _encode(value)

    def _cmd_incr(self, key, amount=1):
        key = _text(key)
        value = int(self.store.strings.get(key, '0')) + int(amount)
        self.store.strings[key] = str(value)
        return value

    def _cmd_incrby(self, key, amount):
        return self._cmd_incr(key, amount)

    def _cmd_decr(self, key, amount=1):
        return self._cmd_incr(key, -amount)

    def _cmd_delete(self, *keys):
        count = 0
        for raw in keys:
            key = _text(raw)
            if self._exists(key):
                self.store._erase(key)
                count += 1
        return count

    def _cmd_exists(self, *keys):
        return sum(1 for raw in keys if self._exists(_text(raw)))

    def _exists(self, key: str) -> bool:
        if self.store._expired(key):
            return False
        return (
            key in self.store.hashes
            or key in self.store.sets
            or key in self.store.lists
            or key in self.store.strings
            or key in self.store.zsets
            or key in self.store.streams
        )

    def _cmd_persist(self, key, **_):
        key = _text(key)
        if key in self.store.ttl_ms:
            self.store.ttl_ms.pop(key)
            return 1
        return 0

    def _cmd_expire(self, key, seconds, **_):
        key = _text(key)
        if not self._exists(key):
            return False
        self.store.ttl_ms[key] = time.monotonic() * 1000 + int(seconds) * 1000
        return True

    def _cmd_pttl(self, key):
        key = _text(key)
        deadline = self.store.ttl_ms.get(key)
        if deadline is None:
            return -2 if not self._exists(key) else -1
        remaining = deadline - time.monotonic() * 1000
        return max(0, int(remaining))

    def _cmd_ttl(self, key):
        pttl = self._cmd_pttl(key)
        return -2 if pttl == -2 else -1 if pttl == -1 else max(0, pttl // 1000)

    def _cmd_dump(self, key):
        key = _text(key)
        if not self._exists(key):
            return None
        kind = next(
            k for k in ('hashes', 'sets', 'lists', 'strings', 'zsets', 'streams') if key in getattr(self.store, k)
        )
        value = getattr(self.store, kind)[key]
        return pickle.dumps({'kind': kind, 'value': value, 'ttl_ms': self.store.ttl_ms.get(key)})

    def _cmd_restore(self, key, ttl, value, replace=False, absttl=False, **_):
        key = _text(key)
        if self._exists(key) and not replace:
            raise ValueError('key exists')
        payload = pickle.loads(value)
        self.store._erase(key)
        getattr(self.store, payload['kind'])[key] = payload['value']
        if ttl:
            if absttl:
                self.store.ttl_ms[key] = int(ttl)
            else:
                self.store.ttl_ms[key] = time.monotonic() * 1000 + int(ttl)
        elif payload.get('ttl_ms'):
            self.store.ttl_ms[key] = payload['ttl_ms']
        return True

    # ---- hashes ---------------------------------------------------------
    def _cmd_hset(self, key, field=None, value=None, mapping=None):
        key = _text(key)
        h = self.store.hashes.setdefault(key, {})
        added = 0
        items = dict(mapping or {})
        if field is not None:
            items[field] = value
        for f, v in items.items():
            f = _text(f)
            if f not in h:
                added += 1
            h[f] = _encode(v)
        return added

    def _cmd_hget(self, key, field):
        key, field = _text(key), _text(field)
        if self.store._expired(key):
            return None
        return self.store.hashes.get(key, {}).get(field)

    def _cmd_hgetall(self, key):
        key = _text(key)
        if self.store._expired(key):
            return {}
        return {field.encode('utf-8'): value for field, value in self.store.hashes.get(key, {}).items()}

    def _cmd_hdel(self, key, *fields):
        key = _text(key)
        h = self.store.hashes.get(key)
        if not h:
            return 0
        removed = 0
        for field in fields:
            if _text(field) in h:
                del h[_text(field)]
                removed += 1
        if not h:
            self.store.hashes.pop(key, None)
        return removed

    def _cmd_hexists(self, key, field):
        return _text(field) in self.store.hashes.get(_text(key), {})

    def _cmd_hincrby(self, key, field, amount=1):
        key, field = _text(key), _text(field)
        h = self.store.hashes.setdefault(key, {})
        new_value = int(h.get(field, '0')) + int(amount)
        h[field] = str(new_value)
        return new_value

    # ---- sets -----------------------------------------------------------
    def _cmd_sadd(self, key, *members):
        key = _text(key)
        s = self.store.sets.setdefault(key, set())
        added = 0
        for member in members:
            member = _text(member)
            if member not in s:
                added += 1
            s.add(member)
        return added

    def _cmd_smembers(self, key):
        key = _text(key)
        if self.store._expired(key):
            return set()
        return {member.encode('utf-8') for member in self.store.sets.get(key, set())}

    def _cmd_srem(self, key, *members):
        key = _text(key)
        s = self.store.sets.get(key)
        if not s:
            return 0
        removed = 0
        for member in members:
            member = _text(member)
            if member in s:
                s.discard(member)
                removed += 1
        if not s:
            self.store.sets.pop(key, None)
        return removed

    def _cmd_sismember(self, key, member):
        return _text(member) in self._cmd_smembers(key)

    def _cmd_scard(self, key):
        return len(self._cmd_smembers(key))

    # ---- lists ----------------------------------------------------------
    def _cmd_rpush(self, key, *values):
        key = _text(key)
        lst = self.store.lists.setdefault(key, [])
        lst.extend(_text(v) for v in values)
        return len(lst)

    def _cmd_lpush(self, key, *values):
        key = _text(key)
        lst = self.store.lists.setdefault(key, [])
        lst[0:0] = [_text(v) for v in values]
        return len(lst)

    def _cmd_lrem(self, key, count, value):
        key, value = _text(key), _text(value)
        lst = self.store.lists.get(key)
        if not lst:
            return 0
        removed = 0
        if count == 0:
            kept = [v for v in lst if v != value]
            removed = len(lst) - len(kept)
            self.store.lists[key] = kept
        else:
            for _ in range(abs(count)):
                try:
                    idx = lst.index(value)
                except ValueError:
                    break
                lst.pop(idx)
                removed += 1
        if not lst:
            self.store.lists.pop(key, None)
        return removed

    def _cmd_lpop(self, key):
        key = _text(key)
        lst = self.store.lists.get(key)
        if not lst:
            return None
        return lst.pop(0)

    def _cmd_llen(self, key):
        return len(self.store.lists.get(_text(key), []))

    # ---- sorted sets (registries) ---------------------------------------
    def _cmd_zadd(self, key, mapping=None, *args, **kwargs):
        key = _text(key)
        z = self.store.zsets.setdefault(key, {})
        items = dict(mapping or {})
        if args and len(args) == 2 and not mapping:
            items[_text(args[1])] = args[0]
        for member, score in items.items():
            z[_text(member)] = float(score)
        return len(items)

    def _cmd_zrem(self, key, *members):
        key = _text(key)
        z = self.store.zsets.get(key)
        if not z:
            return 0
        removed = 0
        for member in members:
            if _text(member) in z:
                del z[_text(member)]
                removed += 1
        return removed

    def _cmd_zscore(self, key, member):
        return self.store.zsets.get(_text(key), {}).get(_text(member))

    def _cmd_zremrangebyscore(self, key, min_score, max_score):
        key = _text(key)
        z = self.store.zsets.get(key)
        if not z:
            return 0

        def bound(value):
            if isinstance(value, str) and value.startswith('('):
                return float(value[1:]), False
            return float(value), True

        low, low_inclusive = bound(min_score)
        high, high_inclusive = bound(max_score)
        doomed = [
            member
            for member, score in z.items()
            if (score > low or (low_inclusive and score == low))
            and (score < high or (high_inclusive and score == high))
        ]
        for member in doomed:
            del z[member]
        return len(doomed)

    def _cmd_zrange(self, key, start=0, end=-1, **_):
        z = self.store.zsets.get(_text(key), {})
        ordered = [m for m, _ in sorted(z.items(), key=lambda kv: (kv[1], kv[0]))]
        return ordered[start : end if end != -1 else None]

    # ---- streams (RQ 3.x result storage) --------------------------------
    _stream_seq = 0

    def _cmd_xadd(self, key, fields, maxlen=None, approximate=False, nomkstream=False, **_):
        key = _text(key)
        stream = self.store.streams.setdefault(key, [])
        FakeRedis._stream_seq += 1
        stream_id = f'{time.time_ns() // 1_000_000}-{FakeRedis._stream_seq}'.encode()
        encoded = {_encode(field): _encode(value) for field, value in dict(fields).items()}
        stream.append((stream_id, encoded))
        if maxlen is not None and len(stream) > int(maxlen):
            del stream[: len(stream) - int(maxlen)]
        return stream_id

    def _cmd_xrevrange(self, key, max_id='+', min_id='-', count=None, **_):
        stream = self.store.streams.get(_text(key), [])
        items = list(reversed(stream))
        if count is not None:
            items = items[: int(count)]
        return [(stream_id, dict(fields)) for stream_id, fields in items]

    def _cmd_xread(self, streams, block=None, count=None, **_):
        result = []
        for key, last_id in dict(streams).items():
            key = _text(key)
            stream = self.store.streams.get(key, [])
            if last_id in ('0-0', b'0-0'):
                entries = list(stream)
            else:
                entries = [entry for entry in stream if entry[0].decode() > _text(last_id)]
            if entries:
                result.append((key.encode(), [(sid, dict(fields)) for sid, fields in entries]))
        return result

    def close(self):
        return None


class _NullLock:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False
