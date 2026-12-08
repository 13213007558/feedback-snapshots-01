#!/usr/bin/env python3
"""Measure peak resident-set size of the Ruby 32 MiB streaming check.

Runs scripts/memory_check.rb in two forked children (baseline setup vs full
transfer) and reads each child's ru_maxrss via os.wait4.  On macOS ru_maxrss
is reported in bytes; on Linux it is KiB.  Emits one JSON line prefixed with
MEMORY_RSS_JSON for the Ruby acceptance runner to assert the < 12 MiB extra
peak-memory budget.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUBY_CANDIDATES = [
    os.environ.get("RUBY_BIN", ""),
    "/opt/homebrew/opt/ruby@3.3/bin/ruby",
    "/usr/bin/ruby",
    "ruby",
]
RUBY = next((p for p in RUBY_CANDIDATES if p and (os.path.isabs(p) is False or os.path.exists(p))), "ruby")

ENV = os.environ.copy()
GEM_HOME = os.path.join(ROOT, ".venv", "gems")
if os.path.isdir(GEM_HOME):
    ENV["GEM_HOME"] = GEM_HOME
    ENV["GEM_PATH"] = GEM_HOME

LIMIT_BYTES = 12 * 1024 * 1024


def run_child(kind):
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.dup2(wfd, 1)
        os.dup2(wfd, 2)
        os.close(rfd)
        os.close(wfd)
        script = os.path.join(ROOT, "scripts", "memory_check.rb")
        os.execve(RUBY, [RUBY, "-I", os.path.join(ROOT, "lib"), script, kind], ENV)
        os._exit(127)
    os.close(wfd)
    output = b""
    while True:
        try:
            chunk = os.read(rfd, 65536)
        except OSError:
            break
        if not chunk:
            break
        output += chunk
    os.close(rfd)
    _, status, rusage = os.wait4(pid, 0)
    text = output.decode("utf-8", "replace")
    if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
        raise SystemExit("memory_check.rb %s failed (exit %s):\n%s" % (kind, os.WEXITSTATUS(status), text))
    if os.WIFSIGNALED(status):
        raise SystemExit("memory_check.rb %s killed by signal %s:\n%s" % (kind, os.WTERMSIG(status), text))
    return rusage.ru_maxrss, text


def rss_bytes(raw):
    if sys.platform == "darwin":
        return raw  # bytes
    return raw * 1024  # Linux ru_maxrss is KiB


def main():
    base_raw, base_out = run_child("baseline")
    peak_raw, transfer_out = run_child("transfer")
    baseline = rss_bytes(base_raw)
    peak = rss_bytes(peak_raw)
    extra = peak - baseline
    result = {
        "platform": sys.platform,
        "ruby": RUBY,
        "baseline_rss_bytes": baseline,
        "transfer_peak_rss_bytes": peak,
        "extra_peak_bytes": extra,
        "extra_peak_mib": round(extra / (1024 * 1024), 3),
        "limit_bytes": LIMIT_BYTES,
        "limit_mib": 12,
        "ok": extra < LIMIT_BYTES,
        "transfer_output": transfer_out.strip(),
    }
    print("MEMORY_RSS_JSON " + json.dumps(result, ensure_ascii=False))
    for line in transfer_out.splitlines():
        if line.strip():
            print(line)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
