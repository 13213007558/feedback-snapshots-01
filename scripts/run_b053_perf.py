#!/usr/bin/env python3
"""B053 performance/memory verification for the HexaPDF content-audit fix.

Compares the pristine baseline library (git HEAD) against the working-tree artifact:
  * P95 of the healthy multi-record parsing workload (median of repeated runs).
  * Peak RSS while consuming a ~50 MiB healthy artwork sample (/usr/bin/time -l).

Usage: python3 scripts/run_b053_perf.py [--mib 50] [--p95-reps 3]
"""
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUBY = str(ROOT / ".venv" / "bin" / "ruby")
PERF = ROOT / "scripts" / "b053_perf.rb"
TMP = Path(os.environ.get("TMPDIR", tempfile.gettempdir())) / "b053-perf"
TMP.mkdir(parents=True, exist_ok=True)
BASE_LIB = TMP / "baseline-lib" / "lib"


def run(argv, env=None):
    return subprocess.run(argv, cwd=str(ROOT), env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def ensure_baseline():
    if BASE_LIB.exists():
        shutil.rmtree(BASE_LIB.parent)
    BASE_LIB.parent.mkdir(parents=True)
    # HexaPDF resolves its data/ directory relative to lib/hexapdf, so archive both trees.
    proc = subprocess.run(["git", "archive", "HEAD", "lib", "data"], cwd=str(ROOT),
                          stdout=subprocess.PIPE, check=True)
    subprocess.run(["tar", "-x", "-C", str(BASE_LIB.parent)], input=proc.stdout, check=True)
    assert (BASE_LIB / "hexapdf" / "content" / "parser.rb").exists()
    assert (BASE_LIB.parent / "data" / "hexapdf").is_dir()
    print(f"baseline source extracted to {BASE_LIB.parent}", flush=True)


def p95_round(libdir, mode):
    env = dict(os.environ)
    out = run([RUBY, "-I" + str(libdir), str(PERF), "p95", mode], env=env)
    if out.returncode != 0:
        print(out.stdout[-4000:])
        raise SystemExit(f"p95 run failed: lib={libdir} mode={mode}")
    match = re.search(r"p95_ms=([\d.]+)", out.stdout)
    if not match:
        raise SystemExit(f"no p95 in output: {out.stdout[-1000:]}")
    return float(match.group(1))


def measure_p95(reps):
    labels = [
        ("baseline-standard", BASE_LIB, "standard"),
        ("artifact-standard", ROOT / "lib", "standard"),
        ("artifact-audit-stream", ROOT / "lib", "audit"),
    ]
    samples = {label: [] for label, _, _ in labels}
    for rep in range(reps):
        ordered = labels if rep % 2 == 0 else list(reversed(labels))
        for label, libdir, mode in ordered:
            value = p95_round(libdir, mode)
            samples[label].append(value)
            print(f"p95 rep={rep} {label}: {value:.4f} ms", flush=True)
    medians = {label: statistics.median(values) for label, values in samples.items()}
    base = medians["baseline-standard"]
    report = {label: {"median_p95_ms": med, "relative_vs_baseline": med / base - 1,
                      "runs_ms": samples[label]}
              for label, med in medians.items()}
    print("\n=== P95 summary (median of run medians) ===")
    for label, data in report.items():
        print(f"{label:24s} p95={data['median_p95_ms']:9.3f} ms  delta={data['relative_vs_baseline']:+.2%}")
    return report


def measure_rss(argv, discard_output=False):
    """Runs one child and returns (peak RSS bytes via wait4 rusage, exit code).

    On macOS ru_maxrss is reported in bytes. Using wait4 avoids relying on /usr/bin/time -l,
    whose sysctl call is blocked in some sandboxes.
    """
    devnull = open(os.devnull, "wb") if discard_output else None
    proc = subprocess.Popen(
        argv, cwd=str(ROOT),
        stdout=devnull if discard_output else None,
        stderr=subprocess.STDOUT if discard_output else None,
    )
    _pid, status, usage = os.wait4(proc.pid, 0)
    if devnull is not None:
        devnull.close()
    if os.WIFEXITED(status):
        code = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        code = -os.WTERMSIG(status)
    else:
        code = 1
    return usage.ru_maxrss, code


def measure_memory(mib):
    fixture = TMP / f"healthy-{mib}mib.pdf"
    if not fixture.exists():
        prep = run([RUBY, "-Ilib", str(PERF), "prepare", str(fixture), str(mib)])
        print(prep.stdout.strip(), flush=True)
        if prep.returncode != 0:
            print(prep.stdout[-4000:])
            raise SystemExit("prepare failed")
    results = {}
    jobs = [
        ("baseline-standard", BASE_LIB, ["consume", str(fixture), "standard"], False),
        ("artifact-standard", ROOT / "lib", ["consume", str(fixture), "standard"], False),
        ("artifact-audit-stream", ROOT / "lib", ["consume", str(fixture), "audit-stream"], False),
        ("artifact-cli-audit-nostate", ROOT / "lib",
         [str(ROOT / "bin" / "hexapdf"), "audit", str(fixture), "--no-state"], True),
    ]
    for label, libdir, tail, discard in jobs:
        if label.startswith("artifact-cli"):
            argv = [RUBY, "-I" + str(libdir), *tail]
        else:
            argv = [RUBY, "-I" + str(libdir), str(PERF), *tail]
        rss, code = measure_rss(argv, discard_output=discard)
        results[label] = {"max_rss_bytes": rss, "max_rss_mib": rss / 1024**2, "exit": code}
        print(f"RSS {label:28s} {rss / 1024**2:8.2f} MiB (exit={code})", flush=True)
    baseline_rss = results["baseline-standard"]["max_rss_bytes"]
    print("\n=== RSS incremental vs baseline-standard ===")
    for label, data in results.items():
        delta = (data["max_rss_bytes"] - baseline_rss) / 1024**2
        data["incremental_mib_vs_baseline"] = delta
        print(f"{label:28s} incremental={delta:+.2f} MiB", flush=True)
    return results


def main():
    mib = 50
    reps = 3
    if "--mib" in sys.argv:
        mib = int(sys.argv[sys.argv.index("--mib") + 1])
    if "--p95-reps" in sys.argv:
        reps = int(sys.argv[sys.argv.index("--p95-reps") + 1])
    ensure_baseline()
    p95 = measure_p95(reps)
    rss = measure_memory(mib)
    receipt = {"mib": mib, "p95": p95, "rss": rss,
               "budget_p95_overhead_max": 0.20, "budget_rss_incremental_mib_max": 16}
    out = TMP / "perf-receipt.json"
    out.write_text(json.dumps(receipt, indent=2))
    print(f"\nreceipt: {out}")
    p95_ok = p95["artifact-standard"]["relative_vs_baseline"] <= 0.20
    rss_ok = all(rss[k]["incremental_mib_vs_baseline"] < 16
                 for k in ("artifact-standard", "artifact-audit-stream", "artifact-cli-audit-nostate"))
    print(f"GATE p95_standard_overhead<=20%: {'PASS' if p95_ok else 'FAIL'}")
    print(f"GATE rss_incremental<16MiB: {'PASS' if rss_ok else 'FAIL'}")
    return 0 if (p95_ok and rss_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
