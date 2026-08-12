"""A from-scratch probabilistic skip list: the memtable's ordered index.

The memtable needs O(log n) expected insert/lookup *and* cheap in-order
iteration (to flush a sorted run to an SSTable). A skip list gives both
without the rebalancing logic a red-black or AVL tree would need, at the
cost of randomness instead of a worst-case guarantee -- the classic
trade-off that makes it the standard memtable structure in real LSM
engines (LevelDB, RocksDB, Cassandra all use a variant of this).

A value of ``None`` represents a tombstone (a recorded delete), not a
missing key -- callers distinguish "not present" from "deleted" by
checking ``key in skiplist`` first.
"""

from __future__ import annotations

import random
from typing import Iterator, Optional

MAX_LEVEL = 16
PROMOTION_P = 0.25


class _Node:
    __slots__ = ("key", "value", "forward")

    def __init__(self, key: Optional[bytes], value: Optional[bytes], level: int):
        self.key = key
        self.value = value
        self.forward: list[Optional["_Node"]] = [None] * (level + 1)


def _random_level() -> int:
    level = 0
    while level < MAX_LEVEL - 1 and random.random() < PROMOTION_P:
        level += 1
    return level


class SkipList:
    """Ordered map from bytes key -> bytes value (or None for a tombstone)."""

    def __init__(self) -> None:
        self._head = _Node(None, None, MAX_LEVEL - 1)
        self._level = 0
        self._size = 0
        self.approx_bytes = 0

    def __len__(self) -> int:
        return self._size

    def _find_predecessors(self, key: bytes) -> list[_Node]:
        update = [self._head] * MAX_LEVEL
        node = self._head
        for level in range(self._level, -1, -1):
            while node.forward[level] is not None and node.forward[level].key < key:
                node = node.forward[level]
            update[level] = node
        return update

    def put(self, key: bytes, value: Optional[bytes]) -> None:
        update = self._find_predecessors(key)
        candidate = update[0].forward[0]
        if candidate is not None and candidate.key == key:
            self.approx_bytes += len(value or b"") - len(candidate.value or b"")
            candidate.value = value
            return

        level = _random_level()
        if level > self._level:
            for i in range(self._level + 1, level + 1):
                update[i] = self._head
            self._level = level

        node = _Node(key, value, level)
        for i in range(level + 1):
            node.forward[i] = update[i].forward[i]
            update[i].forward[i] = node
        self._size += 1
        self.approx_bytes += len(key) + len(value or b"") + 16

    def get(self, key: bytes) -> Optional[bytes]:
        node = self._head
        for level in range(self._level, -1, -1):
            while node.forward[level] is not None and node.forward[level].key < key:
                node = node.forward[level]
        node = node.forward[0]
        if node is not None and node.key == key:
            return node.value
        raise KeyError(key)

    def __contains__(self, key: bytes) -> bool:
        try:
            self.get(key)
            return True
        except KeyError:
            return False

    def __iter__(self) -> Iterator[tuple[bytes, Optional[bytes]]]:
        node = self._head.forward[0]
        while node is not None:
            yield node.key, node.value
            node = node.forward[0]

    def items_from(self, start: Optional[bytes]) -> Iterator[tuple[bytes, Optional[bytes]]]:
        node = self._head
        for level in range(self._level, -1, -1):
            while (
                node.forward[level] is not None
                and start is not None
                and node.forward[level].key < start
            ):
                node = node.forward[level]
        node = node.forward[0]
        while node is not None:
            yield node.key, node.value
            node = node.forward[0]
