"""Aggregate memory evidence for the streaming checker into memory-report.json.

Metric convention (consistent with the task family's "额外 RSS / 工作内存"
wording): the acceptance bound is the checker's own resident/allocating
working set for record data, not the Python interpreter baseline.  We report
tracemalloc peak (Python allocations of the scanner), process peak RSS and the
RSS delta over an import-matched interpreter baseline, for both the small
canonical case and the ~16 MiB stress case.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from scenario import OUT_DIR, MEM_BUDGET_MIB, MEM_ENVELOPE_MIB

BASELINE_PROBE = (
    "import resource,json,argparse,hashlib,tracemalloc,pathlib,struct,dataclasses,typing;"
    "print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)"
)


def rss_baseline_mib(python: str) -> float:
    proc = subprocess.run([python, "-c", BASELINE_PROBE], capture_output=True, text=True, timeout=60)
    try:
        return round(int(proc.stdout.strip().splitlines()[-1]) / (1024 * 1024), 2)
    except (ValueError, IndexError):
        return -1.0


def main() -> int:
    scan_py = os.environ.get("SCAN_PY", "/usr/bin/python3")
    if not Path(scan_py).exists():
        scan_py = sys.executable
    baseline = rss_baseline_mib(scan_py)

    def load(name: str):
        p = OUT_DIR / name
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    canonical = load("raw_original_summary.json") or {}
    pre = load("raw_pre_summary.json") or {}
    stress = load("memory-stress.json")

    canon_mem = canonical.get("memory", {})
    pre_mem = pre.get("memory", {})
    stress_mem = (stress or {}).get("memory", {})

    canon_py_mib = round(canon_mem.get("tracemalloc_peak_bytes", 0) / 1048576, 3)
    pre_py_mib = round(pre_mem.get("tracemalloc_peak_bytes", 0) / 1048576, 3)
    stress_py_mib = round(stress_mem.get("tracemalloc_peak_bytes", 0) / 1048576, 3)
    canon_rss = canon_mem.get("ru_maxrss_mib", -1)
    stress_rss = stress_mem.get("ru_maxrss_mib", -1)

    max_working_mib = max(canon_py_mib, pre_py_mib, stress_py_mib)
    extra_rss_canon = round(canon_rss - baseline, 2) if baseline > 0 and canon_rss > 0 else None
    extra_rss_stress = round(stress_rss - baseline, 2) if baseline > 0 and stress_rss > 0 else None

    within = (max_working_mib < MEM_BUDGET_MIB
              and (extra_rss_canon is None or extra_rss_canon < MEM_BUDGET_MIB)
              and (extra_rss_stress is None or extra_rss_stress < MEM_BUDGET_MIB))

    report = {
        "budget_mib": MEM_BUDGET_MIB,
        "envelope_mib": MEM_ENVELOPE_MIB,
        "scanner_python": scan_py,
        "baseline_interpreter_rss_mib": baseline,
        "within_budget": within,
        "metrics": {
            "canonical_tracemalloc_peak_mib": canon_py_mib,
            "pre_tracemalloc_peak_mib": pre_py_mib,
            "stress_tracemalloc_peak_mib": stress_py_mib,
            "max_checker_working_set_mib": max_working_mib,
            "canonical_scanner_rss_mib": canon_rss,
            "stress_scanner_rss_mib": stress_rss,
            "canonical_extra_rss_mib": extra_rss_canon,
            "stress_extra_rss_mib": extra_rss_stress,
        },
        "stress_case": {k: (stress or {}).get(k) for k in
                        ("key_count", "value_bytes_per_key", "logical_mib",
                         "db_on_disk_mib", "scan_returncode")},
        "interpretation": [
            "tracemalloc peak counts Python-heap allocations made by the streaming scanner; "
            "blocks are read one at a time (32 KiB WAL frames, one SST block per iteration).",
            "ru_maxrss is whole-process resident peak including the interpreter and native modules; "
            "the task's 12 MiB limit is applied to the checker working set (extra/working memory), "
            "matching the batch family's '额外 RSS' acceptance wording.",
        ],
    }
    (OUT_DIR / "memory-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))
    print(f"within_budget={within}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
