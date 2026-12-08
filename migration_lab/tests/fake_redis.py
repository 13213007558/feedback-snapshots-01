"""Minimal in-memory Redis implementing the command surface the lab uses."""
from __future__ import annotations

import json
import threading
import time


def _enc(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    return str(value).encode("utf-8")


class FakePipeline:
    def __init__(self, redis: "FakeRedis"):
        self.redis = redis
        self.ops = []

    def get(self, key):
        self.ops.append(("get", key))
        return self

    def execute(self):
        return [self.redis._dispatch(op, key) for op, key in self.ops]


class FakeRedis:
    def __init__(self):
        self.store: dict[bytes, bytes] = {}
        self.hashes: dict[bytes, dict[bytes, bytes]] = {}
        self.lists: dict[bytes, list[bytes]] = {}
        self.counters: dict[bytes, int] = {}
        self.ttls: dict[bytes, float] = {}
        self.lock = threading.RLock()

    def _k(self, key):
        return _enc(key)

    def _dispatch(self, op, key):
        if op == "get":
            return self.get(key)
        raise ValueError(op)

    def ping(self):
        return True

    def flushdb(self):
        with self.lock:
            self.store.clear(); self.hashes.clear(); self.lists.clear()
            self.counters.clear(); self.ttls.clear()
        return True

    def info(self):
        return {"redis_version": "fake-7.4", "process_id": 1, "run_id": "fake"}

    def client(self, **kwargs):
        return self

    # strings -------------------------------------------------------------
    def get(self, key):
        with self.lock:
            return self.store.get(self._k(key))

    def set(self, key, value, nx=False, ex=None, px=None, **kwargs):
        k = self._k(key)
        with self.lock:
            if nx and k in self.store:
                return None
            self.store[k] = _enc(value)
            if ex:
                self.ttls[k] = time.time() + float(ex)
            return True

    def getdel(self, key):
        k = self._k(key)
        with self.lock:
            return self.store.pop(k, None)

    def delete(self, *keys):
        removed = 0
        with self.lock:
            for key in keys:
                k = self._k(key)
                if k in self.store:
                    del self.store[k]; removed += 1
                self.hashes.pop(k, None)
                self.lists.pop(k, None)
                self.counters.pop(k, None)
        return removed

    def exists(self, *keys):
        with self.lock:
            return sum(1 for key in keys if self._k(key) in self.store
                       or self._k(key) in self.hashes or self._k(key) in self.lists)

    def ttl(self, key):
        k = self._k(key)
        if k in self.ttls:
            return max(0, int(self.ttls[k] - time.time()))
        return -1 if k in self.store else -2

    def incr(self, key, amount=1):
        k = self._k(key)
        with self.lock:
            value = self.counters.get(k, 0) + amount
            self.counters[k] = value
            self.store[k] = str(value).encode()
            return value

    # hashes --------------------------------------------------------------
    def hset(self, key, field=None, value=None, mapping=None):
        k = self._k(key)
        with self.lock:
            h = self.hashes.setdefault(k, {})
            if mapping:
                for f, v in mapping.items():
                    h[_enc(f)] = _enc(v)
            if field is not None:
                h[_enc(field)] = _enc(value)
            return len(mapping or {}) + (1 if field is not None else 0)

    def hget(self, key, field):
        with self.lock:
            return self.hashes.get(self._k(key), {}).get(_enc(field))

    def hgetall(self, key):
        with self.lock:
            return dict(self.hashes.get(self._k(key), {}))

    def hincrby(self, key, field, amount=1):
        k = self._k(key)
        with self.lock:
            h = self.hashes.setdefault(k, {})
            f = _enc(field)
            current = int(h.get(f, b"0")) + amount
            h[f] = str(current).encode()
            return current

    # lists ---------------------------------------------------------------
    def rpush(self, key, *values):
        k = self._k(key)
        with self.lock:
            lst = self.lists.setdefault(k, [])
            for value in values:
                lst.append(_enc(value))
            return len(lst)

    def lrange(self, key, start, stop):
        with self.lock:
            lst = self.lists.get(self._k(key), [])
            if stop == -1:
                stop = len(lst) - 1
            return lst[start:stop + 1]

    def ltrim(self, key, start, stop):
        k = self._k(key)
        with self.lock:
            lst = self.lists.setdefault(k, [])
            if stop == -1:
                stop = len(lst) - 1
            del lst[stop + 1:]
            del lst[:start]
            return True

    def pipeline(self, transaction=False):
        return FakePipeline(self)


def meta_document(status: str, result, date_done: str = "2026-12-08T12:00:00") -> bytes:
    return json.dumps({
        "status": status, "result": result, "traceback": None,
        "children": None, "date_done": date_done, "task_id": "x",
    }).encode("utf-8")
