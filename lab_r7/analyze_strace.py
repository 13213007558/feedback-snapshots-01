#!/usr/bin/env python3
"""Summarize the preserved strace log for SS-261208-R07.

Checks that the trace contains the two kinds of records the acceptance asks
for: native thread creation (clone/clone3 with CLONE_THREAD) and I/O waits
(poll/ppoll/epoll_wait plus DNS recvfrom/sendto with -T durations). Writes
``strace_summary.json`` next to the raw log.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Dict, List

REPO = Path(__file__).resolve().parents[1]
DEFAULT_LOG = REPO / "artifacts-r7" / "r7" / "strace.log"

SYSCALLS = [
    "clone3", "clone", "execveat", "execve",
    "epoll_pwait2", "epoll_pwait", "epoll_wait", "ppoll", "poll",
    "pselect6", "select",
    "recvfrom", "sendto", "recvmsg", "sendmsg",
    "futex", "nanosleep", "clock_nanosleep",
]
DURATION_RE = re.compile(r"<(\d+(?:\.\d+)?)>\s*$")
PREFIX_RE = re.compile(r"^(\d+)\s+\d{2}:\d{2}:\d{2}\.\d+\s+")
CLONE_RE = re.compile(r"\b(clone3?)\s*\(")


def analyze(log_path: Path) -> Dict:
    if not log_path.exists():
        return {"log": str(log_path), "exists": False,
                "ok": False, "reasons": ["strace log missing"]}
    text = log_path.read_text(errors="replace")
    lines = text.splitlines()

    counts: Dict[str, int] = {name: 0 for name in SYSCALLS}
    durations: Dict[str, float] = {name: 0.0 for name in SYSCALLS}
    tids = set()
    clone_thread_records: List[Dict] = []
    dns_records = 0
    io_wait_records = 0
    total_wait_s = 0.0

    for line in lines:
        m = PREFIX_RE.match(line)
        if m:
            tids.add(int(m.group(1)))
        dm = DURATION_RE.search(line)
        duration = float(dm.group(1)) if dm else 0.0
        for name in SYSCALLS:
            if re.search(r"(?:^|[\s<.(])" + re.escape(name) + r"(?:\s*\(|\s+resumed>)", line):
                counts[name] += 1
                durations[name] += duration
        if "CLONE_THREAD" in line and CLONE_RE.search(line):
            ret = re.search(r"=\s*(\d+|-1\s+\w+)", line)
            clone_thread_records.append({
                "line": line[:240],
                "return": ret.group(1) if ret else "?",
                "duration_s": duration,
            })
        if re.search(r"htons\(53\)|inet_addr\(\"127\.0\.0\.[12]\"\)|sin_port=htons\(53\)", line):
            dns_records += 1
        if re.search(r"\b(epoll_wait|epoll_pwait|ppoll|poll|recvfrom|recvmsg)\s*\(", line):
            io_wait_records += 1
            total_wait_s += duration

    clone_threads = len(clone_thread_records)
    io_calls = (counts["epoll_wait"] + counts["epoll_pwait"] + counts["ppoll"]
                + counts["poll"] + counts["recvfrom"] + counts["recvmsg"])
    reasons = []
    if clone_threads < 4:
        reasons.append("too few CLONE_THREAD records: %d" % clone_threads)
    if io_calls < 20:
        reasons.append("too few I/O-wait records: %d" % io_calls)
    if dns_records < 4:
        reasons.append("too few DNS/port-53 I/O records: %d" % dns_records)
    if len(tids) < 4:
        reasons.append("too few traced thread IDs: %d" % len(tids))

    summary = {
        "log": str(log_path),
        "exists": True,
        "total_lines": len(lines),
        "distinct_trace_tids": sorted(tids),
        "distinct_tid_count": len(tids),
        "syscall_counts": {k: v for k, v in counts.items() if v},
        "syscall_total_wait_s": {k: round(v, 6) for k, v in durations.items() if v},
        "clone_thread_records": clone_thread_records[:20],
        "clone_thread_count": clone_threads,
        "dns_port53_records": dns_records,
        "io_wait_record_lines": io_wait_records,
        "io_wait_total_duration_s": round(total_wait_s, 4),
        "required_evidence": {
            "thread_clone_records": clone_threads,
            "io_wait_records": io_calls,
            "dns_io_records": dns_records,
        },
        "ok": not reasons,
        "reasons": reasons,
    }
    out = log_path.parent / "strace_summary.json"
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG)
    args = parser.parse_args()
    summary = analyze(args.log)
    print("strace log: %s" % summary.get("log"))
    if not summary.get("exists"):
        print(json.dumps(summary, indent=2))
        return 1
    print("lines=%d distinct_tids=%d clone_threads=%d dns_records=%d io_wait_lines=%d"
          % (summary["total_lines"], summary["distinct_tid_count"],
             summary["clone_thread_count"], summary["dns_port53_records"],
             summary["io_wait_record_lines"]))
    print("syscall counts:", json.dumps(summary["syscall_counts"], sort_keys=True))
    print("summary written: %s" % (args.log.parent / "strace_summary.json"))
    if not summary["ok"]:
        print("STRACE EVIDENCE INCOMPLETE:")
        for reason in summary["reasons"]:
            print("  -", reason)
        return 1
    print("STRACE EVIDENCE OK: thread clone + I/O wait records preserved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
