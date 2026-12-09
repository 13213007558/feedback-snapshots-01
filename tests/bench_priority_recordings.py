"""
Standalone throughput check for 4,000 consecutive healthy small PRIORITY frames.

Not collected by pytest (the file name does not match ``test_*.py``).  Run with
the project environment, for example::

    .venv/bin/python tests/bench_priority_recordings.py

It times the raw ``Frame.parse_frame_header`` / ``parse_body`` path that the
PRIORITY length hardening touches, and the full chunk-invariant
``priority_audit`` scan.  The task budget is that the hardened library path
adds at most 10% elapsed time over the pinned baseline; compare this script
against the baseline ``src/hyperframe/frame.py`` in a separate checkout with
the same machine load.
"""

from __future__ import annotations

import statistics
import time

from hyperframe.frame import Frame, PriorityFrame
from hyperframe.priority_audit import audit_recording

FRAME_COUNT = 4000


def build_recording(frame_count: int = FRAME_COUNT) -> bytes:
    return b"".join(
        PriorityFrame(
            stream_id=index + 1,
            depends_on=index % 100,
            stream_weight=index % 256,
            exclusive=bool(index % 2),
        ).serialize()
        for index in range(frame_count)
    )


def parse_only(blob: bytes) -> int:
    position = 0
    count = 0
    while position + 9 <= len(blob):
        frame, length = Frame.parse_frame_header(memoryview(blob[position:position + 9]))
        frame.parse_body(memoryview(blob[position + 9:position + 9 + length]))
        position += 9 + length
        count += 1
    assert position == len(blob)
    return count


def _measure(callback, rounds: int = 31, warmup: int = 5) -> tuple[float, float]:
    for _ in range(warmup):
        callback()
    samples = []
    for _ in range(rounds):
        started = time.perf_counter()
        callback()
        samples.append(time.perf_counter() - started)
    return min(samples), statistics.median(samples)


def main() -> None:
    blob = build_recording()
    assert len(blob) == FRAME_COUNT * (9 + 5)

    raw_min, raw_median = _measure(lambda: parse_only(blob))
    audit_min, audit_median = _measure(lambda: audit_recording(blob, session_id="bench"))

    print(f"frames={FRAME_COUNT} bytes={len(blob)}")
    print(f"parse-only  min={raw_min * 1000:.3f} ms median={raw_median * 1000:.3f} ms")
    print(f"priority-audit min={audit_min * 1000:.3f} ms median={audit_median * 1000:.3f} ms")
    print(f"auditor/parse median ratio={audit_median / raw_median:.2f}")


if __name__ == "__main__":
    main()
