#!/usr/bin/env python3
"""Run scripts/b051_perf.rb and measure child peak RSS with os.wait4.

macOS reports ru_maxrss in bytes; Linux in KiB. The extra RSS of the healthy
verification workload is the paired peak difference between the workload child
and an idle child that only loads HexaPDF.
"""
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBY = os.path.join(ROOT, ".venv", "bin", "ruby")
if not os.path.exists(RUBY):
    RUBY = "ruby"
SCRIPT = os.path.join(ROOT, "scripts", "b051_perf.rb")
COUNT = os.environ.get("B051_COUNT", "500")
TIME_BUDGET = 6.0
RSS_BUDGET_MIB = 20.0
DARWIN = sys.platform == "darwin"


def ru_maxrss_bytes(rusage):
    # macOS/Darwin reports ru_maxrss in bytes; Linux reports KiB.
    return rusage.ru_maxrss if DARWIN else rusage.ru_maxrss * 1024


def run_child(args):
    """Fork/exec the ruby workload and return (stdout, rc, maxrss_bytes)."""
    r_fd, w_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r_fd)
        os.dup2(w_fd, 1)
        os.dup2(w_fd, 2)
        os.close(w_fd)
        env = dict(os.environ)
        gem_home = os.path.join(ROOT, ".venv", "gems")
        if os.path.isdir(gem_home):
            env["GEM_HOME"] = gem_home
        lib = os.path.join(ROOT, "lib")
        os.execv(RUBY, [RUBY, f"-I{lib}", SCRIPT] + args)
    os.close(w_fd)
    chunks = []
    while True:
        try:
            data = os.read(r_fd, 65536)
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
    os.close(r_fd)
    _pid, status, rusage = os.wait4(pid, 0)
    rc = os.waitstatus_to_exitcode(status)
    return b"".join(chunks).decode(errors="replace"), rc, ru_maxrss_bytes(rusage)


def main():
    tmp = tempfile.mkdtemp(prefix="b051-perf-", dir=os.environ.get("TMPDIR") or "/tmp")
    gen_out, gen_rc, _ = run_child(["--generate", tmp, COUNT])
    print(gen_out.strip())
    if gen_rc != 0:
        print("generator failed", gen_rc)
        return 2

    t0 = time.monotonic()
    work_out, work_rc, work_rss = run_child(["--workload", tmp, COUNT])
    wall = time.monotonic() - t0
    print(work_out.strip())
    if work_rc != 0:
        print("workload failed", work_rc)
        return 2

    idle_out, idle_rc, idle_rss = run_child(["--idle"])
    print(idle_out.strip())
    if idle_rc != 0:
        print("idle failed", idle_rc)
        return 2

    m = re.search(r"verify_seconds=([0-9.]+)", work_out)
    verify_s = float(m.group(1)) if m else wall
    delta_mib = max(0, work_rss - idle_rss) / (1024 * 1024)
    peak_mib = work_rss / (1024 * 1024)
    idle_mib = idle_rss / (1024 * 1024)
    print(f"B051_RSS idle_peak_mib={idle_mib:.2f} workload_peak_mib={peak_mib:.2f} "
          f"extra_rss_mib={delta_mib:.2f}")
    print(f"B051_RUN wall_seconds={wall:.3f}")
    ok_time = verify_s < TIME_BUDGET
    ok_rss = delta_mib < RSS_BUDGET_MIB
    print(f"B051_RESULT time_under_6s={'PASS' if ok_time else 'FAIL'} "
          f"extra_rss_under_20mib={'PASS' if ok_rss else 'FAIL'}")
    return 0 if (ok_time and ok_rss) else 1


if __name__ == "__main__":
    sys.exit(main())
