#!/usr/bin/env python3
"""
Correlate the connection worker thread's strace records with the backup
phase anchors (throttle / resume / complete) emitted as BKMARK write
markers from the worker thread.

Streaming parser so multi-hundred-MiB strace logs stay memory-safe.

Usage: analyze_strace.py <strace.log> <report-trace.json> <out.json>
Exit code 0 when every correlation check passes.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

TIME_RE = re.compile(r"(\d{2}):(\d{2}):(\d{2})\.(\d{6})")
# strace -f -tt -o layout:  "<tid> HH:MM:SS.us syscall(...)"
# alternate layout:        "[pid <tid>] HH:MM:SS.us syscall(...)"
LINE_RE = re.compile(
    r"^\s*(?:\[pid\s+(?P<pid>\d+)\]\s+)?(?:(?P<tid>\d+)\s+)?"
    r"(?P<time>\d{2}:\d{2}:\d{2}\.\d{6})\s+"
    r"(?P<sys>[\w.]+)\((?P<args>.*)$"
)
MARKER_TEXT_RE = re.compile(r"BKMARK (?P<token>[A-Z_]+)(?P<rest>.*?)(?:\\n)?\s*\"")
WALL_RE = re.compile(r"wall=(\d+\.\d+)")
ANCHOR_TOKENS = ("INIT", "THROTTLE", "RESUME", "VERIFY", "PUBLISH", "COMPLETE")


def to_seconds(ts: str) -> float:
    match = TIME_RE.match(ts)
    assert match, ts
    hours, minutes, seconds, micros = (int(group) for group in match.groups())
    return hours * 3600 + minutes * 60 + seconds + micros / 1_000_000


def parse_strace_stream(strace_path: Path, expected_worker_tid):
    anchors: dict[str, dict] = {}
    marker_tid_counts: dict[int, int] = {}
    syscall_lines_by_tid: dict[int, int] = {}
    futex_by_tid: dict[int, list[float]] = {}
    total_lines = 0
    matched_lines = 0

    with strace_path.open("r", errors="replace") as fh:
        for raw in fh:
            total_lines += 1
            match = LINE_RE.match(raw)
            if not match:
                continue
            matched_lines += 1
            tid_value = match.group("tid") or match.group("pid")
            tid = int(tid_value) if tid_value else None
            timestamp = to_seconds(match.group("time"))
            sysname = match.group("sys")
            args = match.group("args")

            if tid is not None:
                syscall_lines_by_tid[tid] = syscall_lines_by_tid.get(tid, 0) + 1
                if sysname == "futex" and "FUTEX_WAIT" in args:
                    futex_by_tid.setdefault(tid, []).append(timestamp)

            if "BKMARK " in args and sysname == "write":
                text_match = MARKER_TEXT_RE.search(args)
                if text_match:
                    token = text_match.group("token")
                    rest = text_match.group("rest")
                    if tid is not None:
                        marker_tid_counts[tid] = marker_tid_counts.get(tid, 0) + 1
                    wall_match = WALL_RE.search(rest)
                    record = {
                        "token": token,
                        "tid": tid,
                        "strace_time": match.group("time"),
                        "strace_t_s": timestamp,
                        "wall_epoch": float(wall_match.group(1)) if wall_match else None,
                        "line": raw.rstrip("\n")[:400],
                    }
                    # The scenario runs exclusive backups before the overlap
                    # backup; lifecycle tokens such as COMPLETE/PUBLISH recur
                    # per run.  The overlap run is the last one, so keep the
                    # final occurrence of each anchor.
                    if token in ANCHOR_TOKENS:
                        anchors[token] = record

    if expected_worker_tid is None and marker_tid_counts:
        expected_worker_tid = max(marker_tid_counts, key=marker_tid_counts.get)

    worker_tid = expected_worker_tid
    return {
        "worker_tid": worker_tid,
        "anchors": anchors,
        "marker_tid_counts": marker_tid_counts,
        "syscall_lines_by_tid": syscall_lines_by_tid,
        "futex_times": futex_by_tid.get(worker_tid, []) if worker_tid else [],
        "worker_marker_writes": marker_tid_counts.get(worker_tid, 0) if worker_tid else 0,
        "worker_syscall_lines": syscall_lines_by_tid.get(worker_tid, 0) if worker_tid else 0,
        "total_lines": total_lines,
        "matched_lines": matched_lines,
    }


def count_between(times: list[float], start: float, end: float) -> int:
    return sum(1 for value in times if start <= value <= end)


def main() -> int:
    strace_path = Path(sys.argv[1])
    report_path = Path(sys.argv[2])
    out_path = Path(sys.argv[3])

    report = json.loads(report_path.read_text(encoding="utf-8"))
    expected_worker_tid = report.get("backup", {}).get("worker_tid")

    scenario_events = []
    events_path = report_path.parent / "events-trace.jsonl"
    if events_path.exists():
        for line in events_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                scenario_events.append(json.loads(line))
    event_by_kind = {event["kind"]: event for event in scenario_events}

    parsed = parse_strace_stream(strace_path, expected_worker_tid)
    worker_tid = parsed["worker_tid"]
    anchors = parsed["anchors"]

    throttle = anchors.get("THROTTLE")
    resume = anchors.get("RESUME")
    complete = anchors.get("COMPLETE")
    publish = anchors.get("PUBLISH")
    verify = anchors.get("VERIFY")
    init = anchors.get("INIT")

    futex_times = parsed["futex_times"]
    futex_during_throttle = (
        count_between(futex_times, throttle["strace_t_s"], resume["strace_t_s"])
        if throttle and resume
        else 0
    )
    futex_resume_done = (
        count_between(futex_times, resume["strace_t_s"], complete["strace_t_s"])
        if resume and complete
        else 0
    )
    futex_init_throttle = (
        count_between(futex_times, init["strace_t_s"], throttle["strace_t_s"])
        if init and throttle
        else 0
    )

    order_ok = bool(
        throttle
        and resume
        and complete
        and throttle["strace_t_s"] < resume["strace_t_s"] < complete["strace_t_s"]
    )
    anchor_tids = {
        anchor["tid"]
        for anchor in (throttle, resume, complete)
        if anchor is not None and anchor["tid"] is not None
    }
    same_worker = worker_tid is not None and anchor_tids <= {worker_tid}

    event_crosscheck = []
    for marker_token, event_kind in (
        ("THROTTLE", "THROTTLE_APPLIED"),
        ("RESUME", "RESUME_REQUESTED"),
        ("COMPLETE", "BACKUP_DONE"),
    ):
        anchor = anchors.get(marker_token)
        event = event_by_kind.get(event_kind)
        if anchor and anchor["wall_epoch"] is not None and event:
            delta = abs(anchor["wall_epoch"] - event["wall"])
            event_crosscheck.append(
                {
                    "marker": marker_token,
                    "event": event_kind,
                    "marker_wall": anchor["wall_epoch"],
                    "event_wall": event["wall"],
                    "abs_delta_s": round(delta, 4),
                    "aligned": delta <= 5.0,
                }
            )
    wall_aligned = all(item["aligned"] for item in event_crosscheck)

    checks = {
        "worker_tid_identified": worker_tid is not None,
        "anchors_present": bool(throttle and resume and complete),
        "anchors_on_worker_thread": same_worker,
        "anchor_order_throttle_resume_complete": order_ok,
        "worker_futex_waits_during_throttle_ge_3": futex_during_throttle >= 3,
        "worker_futex_waits_resume_to_complete_ge_1": futex_resume_done >= 1,
        "marker_wall_clocks_align_with_events": wall_aligned,
        "publish_and_verify_markers_present": bool(publish and verify),
    }

    result = {
        "strace_log": str(strace_path),
        "strace_log_bytes": strace_path.stat().st_size,
        "worker_tid": worker_tid,
        "marker_tid_counts": {str(key): value for key, value in parsed["marker_tid_counts"].items()},
        "anchors": {
            name: anchors[name]
            for name in ANCHOR_TOKENS
            if name in anchors
        },
        "counts": {
            "strace_lines_total": parsed["total_lines"],
            "strace_lines_parsed": parsed["matched_lines"],
            "worker_syscall_lines": parsed["worker_syscall_lines"],
            "worker_marker_writes": parsed["worker_marker_writes"],
            "worker_futex_wait_records_total": len(futex_times),
            "worker_futex_waits_init_to_throttle": futex_init_throttle,
            "worker_futex_waits_during_throttle_window": futex_during_throttle,
            "worker_futex_waits_resume_to_complete": futex_resume_done,
        },
        "event_crosscheck": event_crosscheck,
        "checks": checks,
        "pass": all(checks.values()),
    }
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        json.dumps(
            {
                "pass": result["pass"],
                "checks": checks,
                "counts": result["counts"],
                "worker_tid": worker_tid,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if result["pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
