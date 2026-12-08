from __future__ import annotations

import time

from rq_migration.memredis import MemoryRedis


def test_two_instances_are_isolated():
    old = MemoryRedis('old')
    new = MemoryRedis('new')
    old.set('k', b'v')
    assert old.get('k') == b'v'
    assert new.get('k') is None
    assert old.dbsize() == 1 and new.dbsize() == 0


def test_set_nx_is_a_fence():
    store = MemoryRedis()
    assert store.set('fence', 'a', nx=True) is True
    assert store.set('fence', 'b', nx=True) is False
    assert store.get('fence') == b'a'


def test_zset_ordering_and_score_filter():
    store = MemoryRedis()
    key = 'z'
    store.zadd(key, {'late': 20.0, 'early': 10.0, 'mid': 15.0})
    assert store.zrangebyscore(key, 0, 15) == [b'early', b'mid']
    assert store.zrange(key, 0, -1) == [b'early', b'mid', b'late']
    assert store.zscore(key, 'early') == 10.0
    assert store.zcard(key) == 3
    store.zrem(key, 'mid')
    assert store.zrange(key, 0, -1) == [b'early', b'late']


def test_hash_and_list_queue_semantics():
    store = MemoryRedis()
    store.hset('h', mapping={'a': '1', 'b': '2'})
    assert store.hget('h', 'a') == b'1'
    store.rpush('q', 'j1', 'j2')
    assert store.lpop('q') == b'j1'
    assert store.llen('q') == 1


def test_ttl_expiry():
    store = MemoryRedis()
    store.set('ephemeral', b'x', ex=0.01)
    assert store.exists('ephemeral') == 1
    time.sleep(0.02)
    assert store.run_expiry() == 1
    assert store.get('ephemeral') is None


def test_pipeline_buffers_results():
    store = MemoryRedis()
    with store.pipeline() as pipe:
        pipe.zadd('z', {'a': 1})
        pipe.rpush('q', 'a')
        results = pipe.execute()
    assert results == [1, 1]
    assert store.zcard('z') == 1 and store.llen('q') == 1
