"""Regression tests for FB-20261209-SS-W01.

Covers the collector's segmented staged-commit recovery contract:

* confirmed groups are durable, individually recoverable segments;
* an independently revoked inner layer is invisible after reopen;
* an uncertain tail group that never commits stays absent;
* concurrent read snapshots keep their original view;
* the end-to-end acceptance harness passes at small scale;
* (opt-in via W01_CHAOS=1) a process killed during background merge work
  never leaves reopen/close stuck in the shutdown merge spin.

The subprocess cases exercise a real process boundary and the built
``lsm`` extension in the active Python environment.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
HARNESS = ROOT / "w01_acceptance.py"

sys.path.insert(0, str(ROOT))

import lsm  # noqa: E402
from lsm_segments import SegmentedIndex  # noqa: E402


def _run_harness(*args, timeout=180):
    return subprocess.run(
        [sys.executable, str(HARNESS), *args],
        capture_output=True, text=True, timeout=timeout, cwd=str(ROOT),
    )


def test_segmented_protocol_durable_groups_and_revoked_layer(tmp_path):
    path = str(tmp_path / "seg.lsm")
    idx = SegmentedIndex(path)
    idx.confirm_group(0, [(b"g0-k0", b"g0-v0"), (b"g0-k1", b"g0-v1")])
    idx.confirm_group(1, [(b"g1-k0", b"g1-v0")])
    idx.revoke_layer([(b"bad-k0", b"bad-v0"), (b"bad-k1", b"bad-v1")])

    # A fresh connection in the same process sees committed segments and
    # not the revoked layer.
    fresh = lsm.LSM(path)
    assert fresh[b"g0-k0"] == b"g0-v0"
    assert fresh[b"g1-k0"] == b"g1-v0"
    with pytest.raises(KeyError):
        fresh[b"bad-k0"]
    fresh.close()
    idx.close()

    # Reopen after a clean close: every confirmed group exists individually.
    reopened = lsm.LSM(path)
    assert reopened[b"g0-k1"] == b"g0-v1"
    assert reopened[b"g1-k0"] == b"g1-v0"
    with pytest.raises(KeyError):
        reopened[b"bad-k1"]
    reopened.close()


def test_concurrent_snapshot_keeps_original_view(tmp_path):
    path = str(tmp_path / "snap.lsm")
    db = lsm.LSM(path)
    with db.transaction():
        db[b"base"] = b"base-v"

    reader = lsm.LSM(path)
    cursor = reader.cursor()
    cursor.__enter__()  # pins the current client snapshot at first()
    try:
        # Writer commits a new group through a separate connection.
        writer = lsm.LSM(path)
        with writer.transaction():
            writer[b"new-group-key"] = b"new-group-value"
        writer.close()

        # The pinned snapshot must still show the old view.
        cursor.first()
        seen = {k: v for k, v in cursor}
        assert seen.get(b"base") == b"base-v"
        assert b"new-group-key" not in seen
    finally:
        cursor.__exit__(None, None, None)
        reader.close()
        db.close()

    # A brand-new snapshot sees the committed group.
    latest = lsm.LSM(path)
    assert latest[b"new-group-key"] == b"new-group-value"
    latest.close()


def test_crash_after_tail_leaves_confirmed_groups_and_hides_tail(tmp_path):
    path = str(tmp_path / "crash.lsm")
    seed = _run_harness("seed", path, "--mib", "1", timeout=120)
    assert seed.returncode == 0, seed.stderr

    writer = _run_harness(
        "writer", path, "--protocol", "segmented", "--crash-at", "after-tail",
        "--kill", "exit", "--groups", "3", "--group-keys", "200",
        "--vsize", "64", "--bad-keys", "100", "--tail-keys", "100",
        timeout=120,
    )
    assert writer.returncode == 9, writer.stderr[-1000:]

    verify = _run_harness(
        "verify", path, "--groups", "3", "--group-keys", "200",
        "--bad-keys", "100", "--tail-keys", "100", timeout=60,
    )
    assert verify.returncode == 0, verify.stderr
    info = json.loads(verify.stdout.strip().splitlines()[-1])
    assert info["groups"] == [200, 200, 200]
    assert info["bad"] == 0
    assert info["tail"] == 0
    assert info["open_s"] < 2.0


def test_acceptance_run_all_quick(tmp_path):
    workdir = tmp_path / "run"
    proc = _run_harness("run-all", "--workdir", str(workdir), "--mib", "2",
                        "--quick", "--timeout", "90", timeout=300)
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    result = json.loads((workdir / "w01_result.json").read_text())
    assert result["pass"] is True, result["problems"]
    assert result["sla"]["ok"] is True
    assert result["snapshot"]["ok"] is True


@pytest.mark.skipif(not os.environ.get("W01_CHAOS"),
                    reason="set W01_CHAOS=1 to run the randomized kill/merge chaos")
def test_chaos_kill_during_compaction_close_always_terminates(tmp_path):
    import random
    path = str(tmp_path / "chaos.lsm")
    seed = _run_harness("seed", path, "--mib", "4", timeout=180)
    assert seed.returncode == 0, seed.stderr
    rnd = random.Random(76407)
    for iteration in range(5):
        delay = round(rnd.uniform(0.05, 1.4), 3)
        writer = _run_harness(
            "writer", path, "--protocol", "segmented", "--crash-at", "after-tail",
            "--kill", "kill", "--groups", "8", "--group-keys", "1200",
            "--vsize", "200", "--bad-keys", "800", "--tail-keys", "800",
            "--worker-thread", "--delay", str(delay), timeout=120,
        )
        assert writer.returncode in (-9, 9, 0), writer.stderr[-1000:]
        # The checker opens and, crucially, closes the recovered database.
        # Before the lsmFlushTreeToDisk progress guard this could spin forever
        # on a merge interrupted by the kill; the subprocess timeout is the
        # regression signal.
        verify = _run_harness(
            "verify", path, "--groups", "8", "--group-keys", "1200",
            "--bad-keys", "800", "--tail-keys", "800", timeout=40,
        )
        assert verify.returncode == 0, "iter %d: %s" % (iteration, verify.stderr[-2000:])
        info = json.loads(verify.stdout.strip().splitlines()[-1])
        assert info["bad"] == 0
        assert info["tail"] == 0
        assert max(info["open_s"], info["close_s"]) < 5.0


if __name__ == "__main__":
    raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", __file__, "-v"]))
