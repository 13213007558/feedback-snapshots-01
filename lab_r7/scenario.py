#!/usr/bin/env python3
"""SS-261208-R07 — DNS generation handoff and bounded in-flight exit drill.

One process, one lab invocation. The drill:

1. Starts two programmable DNS generations (OLD faulty on 127.0.0.1:53,
   NEW healthy on 127.0.0.2:53) and a gevent stream backend + synchronous
   forwarder. Four persistent transfer clients connect through the forwarder
   and keep streaming for the whole drill.
2. Issues a 16-way lookup wave under the OLD generation: 12 names are dropped
   by the old server (native resolver waits out its bounded timeout) and 4
   lookups for the shared cutover name ``cut.r7lab`` get a 6 s late answer
   carrying the old address; their application deadlines fire first.
3. Switches the resolver configuration at runtime (in-place /etc/resolv.conf
   rewrite + in-process generation bump) without restarting anything.
4. Issues the post-cutover wave plus a guarded ``cut.r7lab`` witness under NEW.
   The four OLD late answers return afterwards and must be discarded by the
   generation CAS, leaving the NEW address published.
5. Waits for every old lookup to settle boundedly, samples pool/thread counts
   until idle worker threads expire, then measures ordinary NEW lookup P99
   over 48 queries (3x16).
6. Verifies the four connections never disconnect and writes
   report.json / verdict.txt / events.jsonl / DNS logs.

The script re-executes itself under ``strace -f`` by default so the thread
clone and I/O-wait records are preserved next to the report.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List

# Idle Hub pool workers expire so the worker-thread count returns to the
# normal baseline after the old wave drains. Must be set before gevent reads
# the setting (the pool is constructed lazily on first resolver use).
os.environ.setdefault("GEVENT_THREADPOOL_IDLE_TASK_TIMEOUT",
                      os.environ.get("R7_IDLE_TIMEOUT", "1.5"))

REPO = Path(__file__).resolve().parents[1]
ART = Path(os.environ.get("R7_ART_DIR", str(REPO / "artifacts-r7" / "r7")))
ART.mkdir(parents=True, exist_ok=True)

OLD_LATE_DELAY_S = float(os.environ.get("R7_OLD_LATE_DELAY", "6.0"))
OLD_RESOLV_TIMEOUT = os.environ.get("R7_OLD_RESOLV_TIMEOUT", "8")
DROP_DEADLINE_S = float(os.environ.get("R7_DROP_DEADLINE", "1.2"))
CUT_DEADLINE_S = float(os.environ.get("R7_CUT_DEADLINE", "2.0"))
CUTOVER_OFFSET_S = float(os.environ.get("R7_CUTOVER_OFFSET", "2.5"))
IDLE_WAIT_S = float(os.environ.get("R7_IDLE_WAIT", "3.2"))
MIN_CONN_FRAMES = int(os.environ.get("R7_MIN_CONN_FRAMES", "300"))
P99_LIMIT_MS = 150.0
N_OLD_QUERIES = 16
N_CONNECTIONS = 4
P99_ROUNDS = 3
P99_PER_ROUND = 16

# Thread creation (clone/clone3) plus the I/O-wait family: polling and
# epoll waits, and DNS/stream socket I/O with -T durations. Synchronization
# futex/exec traces are omitted to keep the tracer's ptrace tax low on the
# loaded multi-threaded run while preserving the required evidence.
STRACE_TRACE = (
    "clone,clone3,"
    "poll,ppoll,select,pselect6,epoll_wait,epoll_pwait,"
    "recvfrom,sendto,recvmsg,sendmsg,"
    "nanosleep,clock_nanosleep"
)


class EventLog:
    def __init__(self, path: Path):
        self.path = path
        self.events: List[Dict[str, Any]] = []
        self._fh = path.open("w", encoding="utf-8")

    def emit(self, kind: str, when: float, **payload: Any) -> Dict[str, Any]:
        payload.pop("t", None)  # snapshot() dicts also carry a timestamp key
        rec = {"t": round(when, 4), "kind": kind}
        rec.update(payload)
        self.events.append(rec)
        self._fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self._fh.flush()
        print("[%7.3f] %-22s %s" % (when, kind, json.dumps(payload, ensure_ascii=False)
                                    if payload else ""), flush=True)
        return rec

    def close(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass


def wrap_under_strace() -> None:
    strace = shutil.which("strace")
    if not strace:
        print("strace not found on PATH; running without tracing", flush=True)
        return
    log_path = ART / "strace.log"
    cmd = [
        strace, "-f", "-tt", "-T", "-s", "200",
        "-e", "trace=" + STRACE_TRACE,
        "-o", str(log_path),
        sys.executable, str(Path(__file__).resolve()), "--inner",
    ]
    env = os.environ.copy()
    env["R7_STRACED"] = "1"
    print("Re-executing under strace -> %s" % log_path, flush=True)
    os.execvpe(strace, cmd, env)


def percentile(sorted_values: List[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * pct
    lo = int(rank)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = rank - lo
    return sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac


def run_drill(args: argparse.Namespace) -> int:
    # Imports are deferred so the strace self-wrap only needs the stdlib.
    import gevent
    import gevent.timeout  # noqa: F401
    from lab_r7.dns_fixture import DnsServer
    from lab_r7.generation import (
        NEW_CONFIG, OLD_CONFIG, ResolvConfigManager, ResultLedger, LookupManager,
    )
    from lab_r7.stream_service import (
        BACKEND_PORT, FORWARD_PORT, StreamBackend, Forwarder, StreamClient,
        ConnState,
    )

    t0 = time.monotonic()
    events = EventLog(ART / "events.jsonl")

    def clock() -> float:
        return time.monotonic() - t0

    report: Dict[str, Any] = {
        "task": "SS-261208-R07 DNS generation handoff drill",
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "gevent_version": gevent.__version__,
        "gevent_file": gevent.__file__,
        "pid": os.getpid(),
        "config": {
            "old": {"generation": 1, "nameserver": OLD_CONFIG.nameserver,
                    "resolv_options": "timeout:%s attempts:1" % OLD_RESOLV_TIMEOUT,
                    "late_delay_s": OLD_LATE_DELAY_S,
                    "drop_deadline_s": DROP_DEADLINE_S,
                    "cut_deadline_s": CUT_DEADLINE_S,
                    "cutover_offset_s": CUTOVER_OFFSET_S},
            "new": {"generation": 2, "nameserver": NEW_CONFIG.nameserver,
                    "resolv_options": NEW_CONFIG.resolv_options},
            "load": {"old_wave_queries": N_OLD_QUERIES,
                     "persistent_connections": N_CONNECTIONS,
                     "p99_rounds": P99_ROUNDS, "p99_per_round": P99_PER_ROUND},
            "thresholds": {"p99_ms_max": P99_LIMIT_MS,
                          "min_conn_frames": MIN_CONN_FRAMES},
        },
        "checks": [],
        "metrics": {},
    }

    checks: List[Dict[str, Any]] = []

    def check(name: str, passed: bool, detail: str, **extra: Any) -> None:
        rec = {"name": name, "passed": bool(passed), "detail": detail}
        rec.update(extra)
        checks.append(rec)
        events.emit("check", clock(), check=name, passed=bool(passed), detail=detail)

    config_mgr = ResolvConfigManager(clock=time.monotonic)
    ledger = ResultLedger(config_mgr, clock=time.monotonic)
    lm = LookupManager(config_mgr, ledger, clock=time.monotonic)

    old_cfg = replace(OLD_CONFIG,
                      resolv_options="timeout:%s attempts:1" % OLD_RESOLV_TIMEOUT)
    new_cfg = NEW_CONFIG

    old_dns = DnsServer(
        "OLD", "127.0.0.1",
        records={"stream.r7lab": "127.0.0.1", "cut.r7lab": "10.66.0.1"},
        drop_suffixes=(".old.r7lab",),
        delay={"cut.r7lab": OLD_LATE_DELAY_S},
    )
    new_dns = DnsServer(
        "NEW", "127.0.0.2",
        records={"stream.r7lab": "127.0.0.1", "cut.r7lab": "10.66.0.2"},
        wildcard_suffix=".r7lab", wildcard_ip_prefix="10.66.",
    )

    backend = StreamBackend(t0)
    forwarder = Forwarder(lm, t0)
    states: List[ConnState] = []
    clients = [StreamClient(i, states, t0) for i in range(N_CONNECTIONS)]

    monitor_stop = gevent.event.Event()
    samples: List[Dict[str, Any]] = []

    def monitor() -> None:
        while not monitor_stop.is_set():
            samples.append({
                "t": round(clock(), 3),
                "threads": lm.snapshot(),
                "conns": [s.snapshot() for s in states],
            })
            monitor_stop.wait(0.5)

    monitor_greenlet = gevent.spawn(monitor)
    drill_completed = False

    try:
        # ---- bring up fixtures and services -------------------------------
        old_dns.start(); new_dns.start()
        gevent.sleep(0.3)
        events.emit("dns_fixtures_up", clock(),
                    old=old_dns.address, new=new_dns.address)
        config_mgr.activate(old_cfg)
        events.emit("resolver_config_initial", clock(), generation=1,
                    nameserver=old_cfg.nameserver)

        backend.start(); forwarder.start()
        gevent.sleep(0.3)
        events.emit("services_up", clock(),
                    backend_port=BACKEND_PORT, forward_port=FORWARD_PORT)

        for client in clients:
            client.start()
        established_deadline = time.monotonic() + 8.0
        while time.monotonic() < established_deadline:
            if all(s.connected_mono is not None for s in states):
                break
            gevent.sleep(0.1)
        gevent.sleep(2.0)  # let sustained traffic accumulate
        conn_ready = all(s.connected_mono is not None and s.frames > 0
                         for s in states)
        events.emit("connections_ready", clock(), all_established=conn_ready,
                    conns=[s.snapshot() for s in states])
        check("four_connections_established", conn_ready,
              "%d/%d clients connected and receiving frames" % (
                  sum(1 for s in states if s.connected_mono is not None),
                  N_CONNECTIONS))

        baseline_threads = lm.snapshot()
        events.emit("thread_baseline", clock(), **baseline_threads)

        # ---- OLD generation 16-way wave -----------------------------------
        wave_t0 = time.monotonic()
        events.emit("old_wave_start", clock(), queries=N_OLD_QUERIES,
                    generation=1,
                    plan="4x cut.r7lab late + 12x drop*.old.r7lab")

        cut_recs = [
            lm.start_lookup("cut.r7lab", kind="old_wave",
                            deadline_s=CUT_DEADLINE_S, native_wait_s=14.0)
            for _ in range(4)
        ]
        gevent.sleep(0.5)  # let the four held queries reach the OLD server
        cut_seen = sum(1 for q in old_dns.queries if q["qname"] == "cut.r7lab")
        events.emit("old_cut_queries_sent", clock(), cut_queries_seen=cut_seen)

        drop_recs = [
            lm.start_lookup("drop%02d.old.r7lab" % i, kind="old_wave",
                            deadline_s=DROP_DEADLINE_S, native_wait_s=14.0)
            for i in range(12)
        ]
        old_recs = cut_recs + drop_recs

        # ---- runtime cutover while old lookups are in flight --------------
        target_switch_at = wave_t0 + CUTOVER_OFFSET_S
        wait_s = target_switch_at - time.monotonic()
        if wait_s > 0:
            gevent.sleep(wait_s)
        switch_mono = time.monotonic()
        config_mgr.activate(new_cfg)
        events.emit("cutover", clock(), generation=2,
                    nameserver=new_cfg.nameserver,
                    old_records_terminal_app=sum(
                        1 for r in old_recs if r.app_outcome != "pending"))

        # ---- post-cutover NEW wave + stale-overwrite witness --------------
        gevent.sleep(0.6)
        new_recs = [
            lm.start_lookup("new%02d.new.r7lab" % i, kind="new_wave",
                            deadline_s=20.0, native_wait_s=20.0,
                            generation=2)
            for i in range(P99_PER_ROUND)
        ]
        witness = lm.start_lookup("cut.r7lab", kind="cut_witness",
                                  deadline_s=20.0, native_wait_s=20.0,
                                  generation=2)
        events.emit("new_wave_start", clock(), queries=len(new_recs) + 1,
                    generation=2)

        # ---- bounded drain of every issued old lookup ---------------------
        gevent.joinall([r.greenlet for r in old_recs], timeout=30.0)
        old_settled = all(r.native_outcome != "pending" for r in old_recs)
        drain_old_at = clock()
        events.emit("old_wave_drained", drain_old_at,
                    all_settled=old_settled,
                    app_outcomes=_count(r.app_outcome for r in old_recs),
                    native_outcomes=_count(r.native_outcome for r in old_recs),
                    stale_so_far=len(ledger.stale_discarded))

        gevent.joinall([r.greenlet for r in new_recs + [witness]], timeout=25.0)
        after_drain = lm.snapshot()
        events.emit("after_drain", clock(), **after_drain)
        check("old_lookups_all_terminal", old_settled,
              "all 16 issued old-generation lookups reached a terminal "
              "application and native state",
              records=[r.to_dict() for r in old_recs])

        # The four OLD late cut answers must be guarded, and NEW must own cut.
        cut_old = [r for r in cut_recs]
        stale_cut = [r for r in cut_old if r.ledger_verdict == "stale_discarded"]
        new_cut = ledger.current_success.get("cut.r7lab")
        stale_ok = (len(stale_cut) >= 4 and new_cut is not None
                    and new_cut["generation"] == 2
                    and new_cut["ip"] == "10.66.0.2")
        check("stale_old_answer_guard", stale_ok,
              "4 late OLD cut answers discarded by generation CAS; "
              "cut.r7lab stays on NEW 10.66.0.2",
              stale_discarded=ledger.stale_discarded,
              current_cut=new_cut,
              old_cut_records=[r.to_dict() for r in cut_old])

        # Deterministic CAS self-test (new success then old slow answer).
        v1 = ledger.guard_publish("guard-selftest.r7lab", 2, "10.0.0.2", "selftest-new")
        before = dict(ledger.current_success["guard-selftest.r7lab"])
        v2 = ledger.guard_publish("guard-selftest.r7lab", 1, "10.0.0.1", "selftest-old")
        after = ledger.current_success["guard-selftest.r7lab"]
        cas_ok = (v1 == "published" and v2 == "stale_discarded"
                  and before["ip"] == after["ip"] == "10.0.0.2")
        check("generation_cas_selftest", cas_ok,
              "older-generation write after newer success is rejected")

        # ---- worker threads return to normal range -------------------------
        gevent.sleep(IDLE_WAIT_S)
        after_idle = lm.snapshot()
        events.emit("after_idle_expiry", clock(), **after_idle)
        peak_pool = max((s["threads"]["pool_size"] for s in samples), default=0)
        peak_tasks = max((s["threads"]["proc_tasks"] for s in samples),
                         default=baseline_threads["proc_tasks"])
        recovered = (after_idle["pool_size"] <= 2
                     and after_idle["proc_tasks"] <= baseline_threads["proc_tasks"] + 3)
        check("worker_threads_recovered", recovered,
              "pool_size %d -> %d (peak %d); /proc/self/task %d -> %d "
              "(peak %d, baseline %d)" % (
                  baseline_threads["pool_size"], after_idle["pool_size"],
                  peak_pool, baseline_threads["proc_tasks"],
                  after_idle["proc_tasks"], peak_tasks,
                  baseline_threads["proc_tasks"]),
              baseline=baseline_threads, after_idle=after_idle,
              peak_pool_size=peak_pool, peak_proc_tasks=peak_tasks)

        # ---- P99 under the NEW configuration (post-drain) ------------------
        def p99_round(round_idx: int, name_prefix: str) -> List[float]:
            latencies: List[Dict[str, Any]] = [None] * P99_PER_ROUND  # type: ignore
            errors: List[str] = []

            def one(i: int) -> None:
                name = "%s%02d.%s.r7lab" % (name_prefix, i, name_prefix)
                try:
                    latencies[i] = lm.timed_resolve(name, timeout_s=5.0)["latency_ms"]
                except (Exception, gevent.timeout.Timeout) as exc:
                    errors.append("%s:%r" % (name, exc))

            greens = [gevent.spawn(one, i) for i in range(P99_PER_ROUND)]
            gevent.joinall(greens, timeout=15)
            if errors:
                raise RuntimeError("P99 round %d errors: %s" % (round_idx, errors[:3]))
            return [float(x) for x in latencies]  # type: ignore[arg-type]

        warm = p99_round(-1, "warm")
        events.emit("p99_warmup", clock(), latencies_ms=warm)
        measured: List[float] = []
        round_stats = []
        for r in range(P99_ROUNDS):
            lats = p99_round(r, "p99%d" % r)
            measured.extend(lats)
            round_stats.append({
                "round": r, "count": len(lats),
                "p50_ms": round(percentile(sorted(lats), 0.50), 3),
                "p99_ms": round(percentile(sorted(lats), 0.99), 3),
                "max_ms": round(max(lats), 3),
            })
        measured_sorted = sorted(measured)
        p50 = percentile(measured_sorted, 0.50)
        p95 = percentile(measured_sorted, 0.95)
        p99 = percentile(measured_sorted, 0.99)
        p99_ok = p99 < P99_LIMIT_MS
        check("new_config_p99_under_150ms", p99_ok,
              "NEW-config ordinary lookup P99=%.3f ms over %d queries "
              "(limit %.0f ms)" % (p99, len(measured), P99_LIMIT_MS),
              p50_ms=round(p50, 3), p95_ms=round(p95, 3),
              p99_ms=round(p99, 3), max_ms=round(max(measured), 3),
              count=len(measured), rounds=round_stats)
        report["metrics"]["p99"] = {"p50_ms": p50, "p95_ms": p95,
                                    "p99_ms": p99, "max_ms": max(measured),
                                    "count": len(measured)}

        # Let P99 pool workers expire again and sample the end state.
        gevent.sleep(IDLE_WAIT_S)
        final_threads = lm.snapshot()
        events.emit("thread_final", clock(), **final_threads)
        check("worker_threads_recovered_final",
              final_threads["pool_size"] <= 2
              and final_threads["proc_tasks"] <= baseline_threads["proc_tasks"] + 3,
              "final pool_size=%d proc_tasks=%d (baseline proc_tasks=%d)" % (
                  final_threads["pool_size"], final_threads["proc_tasks"],
                  baseline_threads["proc_tasks"]))

        # ---- connection durability verdict (pre-teardown snapshot) --------
        conn_snapshots = [s.snapshot() for s in states]
        fwd_sessions = forwarder.stats.snapshot()
        be_sessions = backend.stats.snapshot()
        all_hold = all(
            c["alive"] and not c["ever_disconnected"]
            and c["frames_received"] >= MIN_CONN_FRAMES
            and c["seq_gaps"] == 0
            and c["last_progress_age_s"] is not None
            and c["last_progress_age_s"] < 2.0
            for c in conn_snapshots)
        check("four_connections_never_disconnected", all_hold,
              "all 4 connections alive through cutover and P99; "
              "min frames=%d (threshold %d), seq gaps=0, progress fresh" % (
                  min((c["frames_received"] for c in conn_snapshots), default=0),
                  MIN_CONN_FRAMES),
              connections=conn_snapshots,
              forwarder_sessions=fwd_sessions,
              backend_sessions=be_sessions,
              monitor_samples=len(samples))

        # ---- persist DNS ground-truth logs --------------------------------
        old_dns.dump_jsonl(ART / "dns-old.jsonl")
        new_dns.dump_jsonl(ART / "dns-new.jsonl")

        report["metrics"]["timeline"] = {
            "wave_start_offset_s": 0.0,
            "cutover_offset_s": round(switch_mono - wave_t0, 3),
            "old_drain_at_s": drain_old_at,
            "drill_elapsed_s": round(clock(), 3),
        }
        report["config_events"] = config_mgr.events
        report["lookup_records"] = [r.to_dict() for r in ledger.records]
        report["ledger_current_success"] = ledger.current_success
        report["stale_discarded"] = ledger.stale_discarded
        report["publish_events"] = ledger.publish_events
        report["thread_samples"] = samples
        report["thread_baseline"] = baseline_threads
        report["thread_after_drain"] = after_drain
        report["thread_after_idle"] = after_idle
        report["thread_final"] = final_threads
        report["connection_samples_count"] = len(samples)
        report["checks"] = checks
        drill_completed = True
        report["drill_completed"] = True
        report["all_passed"] = all(c["passed"] for c in checks)
        return 0 if report["all_passed"] else 1

    except BaseException as fatal:  # noqa: BLE001 - persist diagnosis in report
        import traceback as _tb
        report["fatal_error"] = repr(fatal)
        report["fatal_traceback"] = _tb.format_exc()[-4000:]
        print("DRILL FATAL: %r" % fatal, flush=True)
        _tb.print_exc()
        raise
    finally:
        monitor_stop.set()
        try:
            gevent.joinall([monitor_greenlet], timeout=1)
        except Exception:  # noqa: BLE001
            pass
        for client in clients:
            try:
                client.shutdown()
            except Exception:  # noqa: BLE001
                pass
        try:
            forwarder.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            backend.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            old_dns.stop(); new_dns.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            config_mgr.restore()
        except Exception:  # noqa: BLE001
            pass
        # Always persist the report so a partial/failed run is diagnosable.
        try:
            report["checks"] = checks
            report["drill_completed"] = drill_completed
            report["all_passed"] = bool(drill_completed) and all(
                c["passed"] for c in checks)
            (ART / "report.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8")
            verdict = render_verdict(report)
            (ART / "verdict.txt").write_text(verdict, encoding="utf-8")
            print("\n" + verdict, flush=True)
        except Exception as exc:  # noqa: BLE001
            print("failed to write report: %r" % exc, flush=True)
        events.close()


def _count(items) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for item in items:
        out[item] = out.get(item, 0) + 1
    return out


def render_verdict(report: Dict[str, Any]) -> str:
    lines = []
    lines.append("=" * 72)
    lines.append("SS-261208-R07 DNS GENERATION HANDOFF DRILL — VERDICT")
    lines.append("=" * 72)
    lines.append("gevent %s (%s)" % (report.get("gevent_version"),
                                     report.get("gevent_file")))
    lines.append("elapsed: %ss" % report.get("metrics", {}).get("timeline", {})
                 .get("drill_elapsed_s", "?"))
    lines.append("")
    for chk in report.get("checks", []):
        mark = "PASS" if chk["passed"] else "FAIL"
        lines.append("[%s] %s" % (mark, chk["name"]))
        lines.append("       %s" % chk["detail"])
    p99 = report.get("metrics", {}).get("p99")
    if p99:
        lines.append("")
        lines.append("P99 latency (NEW config, %d lookups): %.3f ms "
                     "(limit 150 ms); p50=%.3f p95=%.3f max=%.3f" % (
                         p99["count"], p99["p99_ms"], p99["p50_ms"],
                         p99["p95_ms"], p99["max_ms"]))
    stale = report.get("stale_discarded", [])
    lines.append("stale old-generation answers discarded: %d" % len(stale))
    lines.append("")
    if not report.get("drill_completed", True):
        lines.append("DRILL DID NOT COMPLETE; fatal=%s"
                     % report.get("fatal_error", "<unknown>"))
    lines.append("OVERALL: %s" % ("ALL CRITERIA PASSED"
                                  if report.get("all_passed")
                                  else "FAILURES PRESENT"))
    lines.append("artifacts: %s" % ART)
    lines.append("=" * 72)
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inner", action="store_true",
                        help="internal: running under the strace wrapper")
    parser.add_argument("--no-strace", action="store_true",
                        help="do not re-exec under strace")
    args = parser.parse_args()
    if not args.inner and not args.no_strace:
        wrap_under_strace()
    return run_drill(args)


if __name__ == "__main__":
    sys.exit(main())
