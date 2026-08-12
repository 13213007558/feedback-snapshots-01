"""Size-tiered compaction: the background process that keeps read
amplification bounded by periodically merging SSTables together.

Policy is deliberately simple -- "major" compaction only: once the
number of on-disk SSTables reaches ``COMPACTION_THRESHOLD``, merge *all*
of them into a single new table. Real engines use leveled or tiered
compaction that merges subsets to bound write amplification too, but
always-merge-everything has a property worth trading for in a project
this size: it makes tombstone garbage collection trivially correct. A
tombstone can only be dropped once nothing older than it could still be
shadowed by it; if a compaction includes *every* existing table, there
is by definition nothing older left outside the merge, so any tombstone
seen can be safely discarded.

The merge itself is an k-way merge over each table's sorted entry
stream, keyed by ``(key, recency_rank)`` so that when the same key
appears in multiple tables the newest table's entry wins and the rest
are silently discarded.
"""

from __future__ import annotations

import heapq
from typing import Iterator, Optional

from .sstable import SSTable

COMPACTION_THRESHOLD = 4


def should_compact(num_sstables: int, threshold: int = COMPACTION_THRESHOLD) -> bool:
    return num_sstables >= threshold


def merge_sstables(
    tables: list[SSTable], drop_tombstones: bool
) -> Iterator[tuple[bytes, Optional[bytes]]]:
    """Merge ``tables`` (newest-first) into one sorted stream, newest wins."""
    iterators = [table.iter_entries() for table in tables]
    heap: list[tuple[bytes, int, Optional[bytes]]] = []

    def _advance(rank: int) -> None:
        try:
            key, value = next(iterators[rank])
            heapq.heappush(heap, (key, rank, value))
        except StopIteration:
            pass

    for rank in range(len(iterators)):
        _advance(rank)

    while heap:
        key, rank, value = heapq.heappop(heap)
        _advance(rank)
        while heap and heap[0][0] == key:
            _, older_rank, _ = heapq.heappop(heap)
            _advance(older_rank)
        if value is not None or not drop_tombstones:
            yield key, value


def compact_all(tables: list[SSTable]) -> list[tuple[bytes, Optional[bytes]]]:
    return list(merge_sstables(tables, drop_tombstones=True))
