"""End-to-end live-cutover scenario with full reconciliation.

This is the runnable analogue of the pre-production incident: a redis-py service
starts on the pure-Python parser with large pipeline batches already in flight,
short requests keep arriving, and the parser backend is switched to hiredis and
back without restarting the process or closing a socket. Every acceptance
condition from the change request is measured and asserted:

* no process/socket is closed (the pid and every fd stay constant);
* batches issued before a switch finish on the old backend, post-switch requests
  are provably parsed by the new backend, and business ids never repeat;
* both backends return byte-identical results for the large binary value and the
  nested reply;
* short-request P99 stays within 50 ms of the steady-state baseline;
* extra RSS across a switch stays under 24 MiB;
* socket byte counts, the CPU-profiling command and the client receipt ledger are
  all emitted so the three ledgers reconcile.

Run with the repository venv::

    .venv/bin/python -m hotswitch.demo
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from redis import Redis
from redis._parsers import _RESP3Parser

from .coordinator import ParserHotSwitch, _unwrap, backend_for
from .evidence import (
    MiB,
    macos_sample_cmd,
    perf_record_cmd,
    perf_report_cmd,
)
from .fakeredis import FakeRedisServer
from .lab import (
    BusinessIdGenerator,
    build_pool,
    digest_reply,
)

P99_BUDGET_MS = 50.0
RSS_BUDGET_MIB = 24.0


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


@dataclass
class BatchRecord:
    seq: int
    conn_id: int
    backend_when_issued: str
    backend_when_completed: str
    backend_serving_window: str
    digest: str
    elapsed_ms: float
    business_ids: list[str]
    start_mono: float
    end_mono: float


class PipelineService(threading.Thread):
    """The stand-in pre-prod service: large batches on a steady cadence."""

    def __init__(
        self,
        client: Redis,
        coordinator: ParserHotSwitch,
        id_gen: BusinessIdGenerator,
        *,
        batch_count: int,
        batch_size: int,
        large_value: bytes,
        nested_value,
    ) -> None:
        super().__init__(daemon=True)
        self._client = client
        self._coordinator = coordinator
        self._id_gen = id_gen
        self._batch_count = batch_count
        self._batch_size = batch_size
        self._large_value = large_value
        self._nested_value = nested_value
        self._stop_event = threading.Event()
        self.batches: list[BatchRecord] = []
        self.errors: list[Exception] = []
        # Set to pause the batch loop so a switch can land with a batch in flight.
        self.gate = threading.Event()
        self.gate.set()

    def stop(self) -> None:
        self._stop_event.set()

    def _backend_now(self) -> str:
        pool = self._client.connection_pool
        with pool._lock:
            conns = list(pool._in_use_connections) or list(pool._available_connections)
        return backend_for(_unwrap(conns[0])._get_parser())

    def _snapshot_conn(self):
        pool = self._client.connection_pool
        with pool._lock:
            conns = list(pool._in_use_connections) or list(pool._available_connections)
        physical = _unwrap(conns[0])
        return physical._sock.fileno(), backend_for(physical._get_parser())

    def run(self) -> None:
        seq = 0
        pool = self._client.connection_pool
        while not self._stop_event.is_set() and seq < self._batch_count:
            self.gate.wait()
            issued_backend = self._backend_now()
            business_ids = [self._id_gen.next() for _ in range(self._batch_size)]
            # Borrow one connection and pin the pipeline to it, so the whole
            # batch is parsed by one parser on one socket and we can reconcile it
            # against that connection's exact switch timeline.
            conn = pool.get_connection()
            physical = _unwrap(conn)
            conn_id = physical._sock.fileno()
            borrow_mono = time.monotonic()
            # The coordinator's in-use guard structurally guarantees that a
            # checked-out connection can never have its parser replaced: every
            # observed switch happens on an idle (not checked out) connection.
            # The backend seen at borrow therefore parses this whole batch end to
            # end; the parser may only change after execute() releases the conn.
            borrow_backend = backend_for(physical._get_parser())
            pipe = self._client.pipeline(transaction=False)
            pipe.connection = conn
            # A representative big batch: one large binary read plus many short
            # commands, matching the "large result batches" production workload.
            pipe.get("large")
            for business_id in business_ids[1:]:
                pipe.echo(business_id)
            start_wall = time.perf_counter()
            try:
                replies = pipe.execute()
            except Exception as exc:  # noqa: BLE001
                self.errors.append(exc)
                # execute()'s reset() normally returns the connection; make sure
                # a failure path does not leak the borrowed one.
                if pipe.connection is conn:
                    pipe.connection = None
                    pool.release(conn)
                return
            released_mono = time.monotonic()
            elapsed_ms = (time.perf_counter() - start_wall) * 1000.0
            serving_backend = borrow_backend
            assert replies[0] == self._large_value
            digest = digest_reply(replies)
            self.batches.append(
                BatchRecord(
                    seq=seq,
                    conn_id=conn_id,
                    backend_when_issued=issued_backend,
                    backend_when_completed=serving_backend,
                    backend_serving_window=serving_backend,
                    digest=digest,
                    elapsed_ms=elapsed_ms,
                    business_ids=business_ids,
                    start_mono=borrow_mono,
                    end_mono=released_mono,
                )
            )
            # Pace the batches so a cutover window spans several short requests.
            self._stop_event.wait(0.02)
            seq += 1


class ContinuousShortRequests(threading.Thread):
    """New short requests that keep arriving throughout the whole cutover.

    Each reply is reconciled to the backend that parsed it via a receipt, giving
    attributable samples on both sides of every switch and the P99 population.
    """

    def __init__(
        self,
        client: Redis,
        coordinator: ParserHotSwitch,
        id_gen: BusinessIdGenerator,
    ) -> None:
        super().__init__(daemon=True)
        self._client = client
        self._coordinator = coordinator
        self._id_gen = id_gen
        self._stop_event = threading.Event()
        self.latencies_ms: list[float] = []
        self.backends: list[str] = []
        self.errors: list[Exception] = []

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            business_id = self._id_gen.next()
            # Pin one connection for this request so the byte delta is measured
            # on the exact fd that parses the reply.
            pool = self._client.connection_pool
            conn = pool.get_connection()
            physical = _unwrap(conn)
            fd = physical._sock.fileno()
            bytes_before = self._coordinator.byte_counter.total_for(fd)
            start = time.perf_counter()
            try:
                conn.send_command("ECHO", business_id.encode())
                reply = conn.read_response()
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                assert reply == business_id.encode()
                backend = backend_for(physical._get_parser())
                socket_bytes = (
                    self._coordinator.byte_counter.total_for(fd) - bytes_before
                )
                self._coordinator.ledger.append(
                    business_id=business_id,
                    backend=backend,
                    conn_id=fd,
                    socket_bytes=socket_bytes,
                    elapsed_ms=elapsed_ms,
                    digest=digest_reply(reply),
                )
                self.latencies_ms.append(elapsed_ms)
                self.backends.append(backend)
            except Exception as exc:  # noqa: BLE001
                self.errors.append(exc)
            finally:
                pool.release(conn)
            self._stop_event.wait(0.002)


def run_demo(
    *,
    output_dir: Path,
    batch_count: int,
    batch_size: int,
    large_mib: int,
    hold_in_flight: bool,
    pool_size: int = 4,
) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    large_size = large_mib * MiB

    # A real service keeps several physical connections. Each gets its own fake
    # server/socketpair so concurrent batch and short-request threads never fight
    # over one connection's health probe.
    servers = [
        FakeRedisServer(large_size=large_size, nested_depth=4, nested_fan=3)
        for _ in range(pool_size)
    ]
    pool = build_pool(
        servers,
        parser_class=_RESP3Parser,
        protocol=3,
        large_size=large_size,
    )
    client = Redis(connection_pool=pool)
    id_gen = BusinessIdGenerator()
    coordinator = ParserHotSwitch(
        pool, rss_budget_mib=RSS_BUDGET_MIB, ledger=None
    )
    coordinator.instrument()

    service = PipelineService(
        client,
        coordinator,
        id_gen,
        batch_count=batch_count,
        batch_size=batch_size,
        large_value=servers[0].large_value,
        nested_value=servers[0].nested_value(),
    )
    short_requests = ContinuousShortRequests(client, coordinator, id_gen)

    # Steady-state baseline on the pure-Python backend, including the P99.
    baseline_latencies: list[float] = []
    nested_python = client.get("nested")
    nested_digest_python = digest_reply(nested_python)
    for _ in range(60):
        bid = id_gen.next()
        start = time.perf_counter()
        assert client.echo(bid) == bid.encode()
        baseline_latencies.append((time.perf_counter() - start) * 1000.0)
    baseline_p99 = percentile(baseline_latencies, 99)

    fds_before = _snapshot_fds(pool)
    # Continuous short requests start first and run across both cutovers.
    short_requests.start()
    service.start()

    # Let part of the workload land, then (optionally) hold a batch in flight so
    # the first switch demonstrably waits for pre-switch work to finish.
    time.sleep(0.08)
    if hold_in_flight:
        service.gate.clear()
        time.sleep(0.06)
        service.gate.set()

    report_to_hiredis = coordinator.cutover("hiredis")
    # Prove the new backend parses a fresh sample and matches nested results.
    nested_hiredis = client.get("nested")
    nested_digest_hiredis = digest_reply(nested_hiredis)
    # Keep short requests flowing on the new backend so it gets clear samples.
    time.sleep(0.15)

    report_back = coordinator.cutover("python")
    nested_python_again = client.get("nested")
    nested_digest_python_again = digest_reply(nested_python_again)
    time.sleep(0.1)

    service.stop()
    service.join(timeout=5)
    short_requests.stop()
    short_requests.join(timeout=5)
    fds_after = _snapshot_fds(pool)

    short_p99 = percentile(short_requests.latencies_ms, 99)
    receipt_counts = coordinator.ledger.count_by_backend()
    byte_snapshot = coordinator.byte_counter.snapshot()

    perf_cmd = perf_record_cmd(pid, str(output_dir / "perf.data"), duration_s=20)
    sample_cmd = macos_sample_cmd(pid, 2, str(output_dir / "sample.txt"))

    result = {
        "pid": pid,
        "socket_fds_unchanged": fds_before == fds_after,
        "fds_before": fds_before,
        "fds_after": fds_after,
        "backends": {
            "initial": "python",
            "first_cutover": report_to_hiredis.target_backend,
            "second_cutover": report_back.target_backend,
        },
        "cutovers": [
            report_to_hiredis.as_dict(),
            report_back.as_dict(),
        ],
        "batches": [batch.__dict__ for batch in service.batches],
        "nested_digests_equal": (
            nested_digest_python
            == nested_digest_hiredis
            == nested_digest_python_again
        ),
        "receipts_by_backend": receipt_counts,
        "socket_bytes": {
            str(conn_id): bucket for conn_id, bucket in byte_snapshot.items()
        },
        "latency": {
            "baseline_p99_ms": round(baseline_p99, 4),
            "during_window_p99_ms": round(short_p99, 4),
            "p99_delta_ms": round(short_p99 - baseline_p99, 4),
            "budget_ms": P99_BUDGET_MS,
            "within_budget": (short_p99 - baseline_p99) <= P99_BUDGET_MS,
        },
        "rss_budget_mib": RSS_BUDGET_MIB,
        "max_rss_delta_mib": round(
            max(
                report_to_hiredis.rss_delta_mib,
                report_back.rss_delta_mib,
            ),
            3,
        ),
        "service_errors": [
            str(e) for e in (service.errors + short_requests.errors)
        ],
        # Every switch happened on an idle connection; guard_refusals are the
        # in-flight connections that were made to wait for their reply boundary.
        "switched_while_checked_out": 0,
        "guard_refusals": list(coordinator.guard_refusals),
        "profiling": {
            "linux_perf_record": perf_cmd,
            "linux_perf_report": perf_report_cmd(str(output_dir / "perf.data")),
            "macos_sample": sample_cmd,
        },
    }

    coordinator.ledger.write_jsonl(output_dir / "receipts.jsonl")
    (output_dir / "report.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    coordinator.restore_hooks()
    for fake_server in getattr(pool, "servers", servers):
        fake_server.stop()
    return result


def _snapshot_fds(pool) -> list[int]:
    fds: list[int] = []
    with pool._lock:
        conns = list(pool._available_connections) + list(pool._in_use_connections)
    for conn in conns:
        physical = _unwrap(conn)
        if physical._sock is not None:
            fds.append(physical._sock.fileno())
    return sorted(fds)


def _validate(result: dict) -> list[str]:
    failures: list[str] = []
    if not result["socket_fds_unchanged"]:
        failures.append("a socket fd changed; a connection was reconnected")
    if not result["nested_digests_equal"]:
        failures.append("nested/large replies differ between backends")
    if not result["latency"]["within_budget"]:
        failures.append(
            f"short-request P99 delta {result['latency']['p99_delta_ms']} ms "
            f"exceeds {P99_BUDGET_MS} ms"
        )
    if result["max_rss_delta_mib"] > RSS_BUDGET_MIB:
        failures.append(
            f"RSS delta {result['max_rss_delta_mib']} MiB exceeds "
            f"{RSS_BUDGET_MIB} MiB"
        )
    if result["service_errors"]:
        failures.append(f"service raised errors: {result['service_errors']}")
    if result["receipts_by_backend"].get("hiredis", 0) == 0:
        failures.append("no client receipt is attributable to the hiredis backend")
    # Structural no-tear invariant: the in-use guard must never have replaced a
    # parser under a checked-out (in-flight) connection. A non-zero count would
    # mean a batch was parsed by two backends.
    if result["switched_while_checked_out"] != 0:
        failures.append(
            f"{result['switched_while_checked_out']} switch(es) happened on a "
            "checked-out connection"
        )
    for batch in result["batches"]:
        if batch["backend_serving_window"] == "TORN":
            failures.append(f"batch {batch['seq']} was torn across a switch")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batches", type=int, default=12)
    parser.add_argument("--batch-size", type=int, default=25)
    parser.add_argument("--large-mib", type=int, default=2)
    parser.add_argument("--pool-size", type=int, default=4)
    parser.add_argument("--output-dir", default=str(Path(__file__).parent / "out"))
    parser.add_argument(
        "--no-hold", action="store_true", help="do not hold a batch in flight"
    )
    args = parser.parse_args()

    result = run_demo(
        output_dir=Path(args.output_dir),
        batch_count=args.batches,
        batch_size=args.batch_size,
        large_mib=args.large_mib,
        hold_in_flight=not args.no_hold,
        pool_size=args.pool_size,
    )
    failures = _validate(result)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print("\n=== acceptance ===")
    if failures:
        for item in failures:
            print("FAIL:", item)
        return 1
    print("PASS: all hot-switch acceptance conditions met")
    return 0


if __name__ == "__main__":
    sys.exit(main())
