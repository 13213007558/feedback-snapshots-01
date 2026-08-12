"""Randomized property test: a sequence of puts, deletes, gets, explicit
flushes/compactions, and simulated crash-restarts (opening a fresh
LSMTree over the same directory without ever calling close()) must
always agree with a plain-dict reference model. This is the same idea
as raft-kv-store's chaos campaign, applied to the storage-engine layer:
correctness checked over thousands of randomized interleavings rather
than a handful of hand-picked scenarios.
"""

from pathlib import Path

import pytest

from lsm.engine import LSMTree

NUM_OPS = 150
KEYSPACE_SIZE = 30


def _run_trial(directory: Path, seed: int) -> None:
    rng = __import__("random").Random(seed)
    reference: dict[bytes, bytes] = {}
    keyspace = [f"key-{i:03d}".encode() for i in range(KEYSPACE_SIZE)]
    memtable_max_bytes = rng.choice([80, 300, 1000])
    compaction_threshold = rng.choice([2, 3, 4])

    db = LSMTree(
        directory, memtable_max_bytes=memtable_max_bytes, compaction_threshold=compaction_threshold
    )
    try:
        for _ in range(NUM_OPS):
            action = rng.random()
            key = rng.choice(keyspace)

            if action < 0.45:
                value = str(rng.random()).encode()
                reference[key] = value
                db.put(key, value)
            elif action < 0.65:
                reference.pop(key, None)
                db.delete(key)
            elif action < 0.80:
                if key in reference:
                    assert db.get(key) == reference[key]
                else:
                    with pytest.raises(KeyError):
                        db.get(key)
            elif action < 0.90:
                db.flush()
            elif action < 0.97:
                db.compact()
            else:
                # Simulated crash: no close(), just reopen over the same directory.
                db = LSMTree(
                    directory,
                    memtable_max_bytes=memtable_max_bytes,
                    compaction_threshold=compaction_threshold,
                )

        for key in keyspace:
            if key in reference:
                assert db.get(key) == reference[key]
            else:
                with pytest.raises(KeyError):
                    db.get(key)

        assert dict(db.scan()) == reference
    finally:
        db.close()


@pytest.mark.parametrize("seed", range(50))
def test_fuzz_matches_reference_dict(tmp_path: Path, seed: int):
    _run_trial(tmp_path, seed)
