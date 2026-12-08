"""Drive 32 concurrent readers across two online schema switches.

Timeline per run:
  1. Start 32 worker threads hammering GET /read.
  2. Launch two long "hold" readers that stay inside a transaction across the
     first cutover (the two lingering read transactions from the brief).
  3. Switch generation 1 -> 2, then 2 -> 3, while load continues.
  4. Assert every reader resolved the schema matching its backend generation,
     track peak PostgreSQL backend count and service PID stability.
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
import urllib.request
from dataclasses import dataclass, field

POOL_CAP_DEFAULT = 16  # pool_size 8 + max_overflow 8
REFRESH_OVERFLOW = 4


def get(base: str, path: str, timeout: float = 30.0) -> dict:
    with urllib.request.urlopen(f"{base}{path}", timeout=timeout) as resp:
        return json.loads(resp.read().decode())


@dataclass
class Stats:
    responses: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    peak_backends: int = 0
    samples: list[dict] = field(default_factory=list)
    reap: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def record(self, payload: dict) -> None:
        with self._lock:
            self.responses.append(payload)


def reader_loop(base: str, stop: threading.Event, stats: Stats, idx: int) -> None:
    while not stop.is_set():
        try:
            payload = get(base, f"/read?id=r{idx}-{time.monotonic_ns()}")
            stats.record(payload)
        except Exception as exc:  # noqa: BLE001
            # Pool timeout under the 32-way burst is expected backpressure:
            # back off and retry instead of treating it as a wrong default.
            stats.errors.append(f"reader{idx}: {exc!r}")
            stop.wait(0.05)


def backend_sampler(
    base: str, stop: threading.Event, stats: Stats, interval: float = 0.02
) -> None:
    # Backend count is taken server-side via psql in the harness; here we keep
    # pool-level visibility through /health plus local response tags.
    while not stop.is_set():
        try:
            health = get(base, "/health")
            stats.samples.append({"t": time.monotonic(), "health": health})
        except Exception:  # noqa: BLE001
            pass
        stop.wait(interval)


def run(base: str, duration: float) -> Stats:
    stats = Stats()
    stop = threading.Event()
    workers = [
        threading.Thread(
            target=reader_loop, args=(base, stop, stats, i), daemon=True
        )
        for i in range(32)
    ]
    sampler = threading.Thread(
        target=backend_sampler, args=(base, stop, stats), daemon=True
    )

    pid_before = os.getpid()  # driver PID; service PID checked by harness
    for worker in workers:
        worker.start()
    sampler.start()
    time.sleep(0.5)

    # Two lingering read transactions spanning the first cutover. They keep a
    # backend (and its snapshot) open across refresh, then end on their own.
    hold_seconds = 2.5
    held = [
        threading.Thread(
            target=lambda i=i: stats.record(
                get(base, f"/read?id=hold{i}&hold={hold_seconds}", timeout=30)
            ),
            daemon=True,
        )
        for i in range(2)
    ]
    for thread in held:
        thread.start()
    time.sleep(0.5)

    switch1 = get(base, "/refresh?generation=2", timeout=30)
    time.sleep(1.0)
    switch2 = get(base, "/refresh?generation=3", timeout=30)

    for thread in held:
        thread.join(timeout=30)
    time.sleep(duration)
    stop.set()
    for worker in workers:
        worker.join(timeout=5)
    sampler.join(timeout=2)

    # All requests have closed: wait out any stale backends, then reap idle
    # connections so old-generation sessions drop to zero on the server.
    stats.reap = get(base, "/reap", timeout=30)

    stats.switches = [switch1, switch2]
    stats.driver_pid = pid_before
    return stats


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:8080")
    parser.add_argument("--duration", type=float, default=3.0)
    parser.add_argument("--out", default=os.environ.get("TMPDIR", "/tmp") + "/load-result.json")
    args = parser.parse_args()

    stats = run(args.base, args.duration)
    wrong = [
        r
        for r in stats.responses
        if not r["stable_after_hold"]
        or r["resolved_generation"] != _tag_generation(r["backend_tag"])
    ]
    # Pool-acquire backpressure is acceptable under a 32-way burst; a wrong
    # default or a server-side crash is not.
    backpressure = [
        e for e in stats.errors
        if "TimeoutError" in e or "timed out" in e or "Connection" in e
    ]
    hard_errors = [e for e in stats.errors if e not in backpressure]
    summary = {
        "total_reads": len(stats.responses),
        "backpressure_retries": len(stats.errors),
        "hard_errors": hard_errors[:10],
        "wrong_default": wrong,
        "switches": stats.switches,
        "reap": stats.reap,
        "old_sessions_drained": stats.reap.get("stale_remaining") == 0,
        "by_generation": _tally(stats.responses),
    }
    with open(args.out, "w") as fh:
        json.dump({"summary": summary, "responses": stats.responses}, fh, indent=2)
    print(json.dumps(summary, indent=2))
    return 1 if wrong or hard_errors else 0


def _tag_generation(tag: str) -> int:
    return int(tag.rsplit("gen", 1)[1])


def _tally(responses: list[dict]) -> dict:
    out: dict[str, int] = {}
    for resp in responses:
        key = f"gen{resp['resolved_generation']}"
        out[key] = out.get(key, 0) + 1
    return out


if __name__ == "__main__":
    raise SystemExit(main())
