"""Offline checks for the verification logic (no broker required)."""
from __future__ import annotations

from .service import build_verdict


def _ids(n: int) -> dict:
    return {f"file-{i:06d}": {} for i in range(1, n + 1)}


def _terminal(n: int) -> dict:
    return {
        f"file-{i:06d}": [{"message_id": f"file-{i:06d}"}]
        for i in range(1, n + 1)
    }


def run_selftest() -> int:
    snapshots = {
        "old": {
            "metrics": {"ready": 0, "unacked": 0, "consumers": 0},
            "bindings": ["files.new"],
            "queues": ["files.import"],
        },
        "new": {
            "metrics": {"ready": 0, "unacked": 0, "consumers": 0},
            "bindings": ["files.new"],
            "queues": ["files.import"],
        },
    }
    backlog = {
        "old": [{"ready": 0, "age_s": 0.2}],
        "new": [{"ready": 3, "age_s": 0.2}, {"ready": 0, "age_s": 0.9}],
    }
    good = build_verdict(
        snapshots=snapshots,
        pressure={"sent": 10, "sent_confirmed": 10},
        sent_ids=_ids(10),
        terminal_ids=_terminal(10),
        old_consumer_inflight_max=1,
        new_consumer_inflight_max=1,
        backlog_samples=backlog,
    )
    assert good["passed"], good

    cases = {
        "residual-binding": {
            **snapshots,
            "old": {
                **snapshots["old"],
                "bindings": ["files.new", "files.retired"],
            },
        },
        "missing-id": snapshots,
        "duplicate-id": snapshots,
        "unacked": {
            **snapshots,
            "new": {
                **snapshots["new"],
                "metrics": {"ready": 0, "unacked": 4, "consumers": 0},
            },
        },
    }
    for name, bad_snapshots in cases.items():
        terminal = _terminal(10)
        if name == "missing-id":
            terminal.pop("file-000005")
        if name == "duplicate-id":
            terminal["file-000005"].append({"message_id": "file-000005"})
        verdict = build_verdict(
            snapshots=bad_snapshots,
            pressure={"sent": 10, "sent_confirmed": 10},
            sent_ids=_ids(10),
            terminal_ids=terminal,
            old_consumer_inflight_max=1,
            new_consumer_inflight_max=1,
            backlog_samples=backlog,
        )
        assert not verdict["passed"], (name, verdict)

    slow_backlog = {
        "old": [{"ready": 0, "age_s": 0.2}],
        "new": [{"ready": 2, "age_s": 2.6}],
    }
    verdict = build_verdict(
        snapshots=snapshots,
        pressure={"sent": 10, "sent_confirmed": 10},
        sent_ids=_ids(10),
        terminal_ids=_terminal(10),
        old_consumer_inflight_max=1,
        new_consumer_inflight_max=1,
        backlog_samples=slow_backlog,
    )
    assert not verdict["passed"], verdict
    print("selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_selftest())
