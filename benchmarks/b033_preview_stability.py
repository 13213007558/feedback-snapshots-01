#!/usr/bin/env python3
"""B033 / UID 77735 verification: variable-length id preview cursor stability.

Replays the device-archive scenario from the feedback task
"变量长度位值越界后的读取位置稳定":

* A record is a variable-length business id (bitstring's unsigned
  exponential-Golomb ``ue`` code; a legal zero id is the single bit ``1``)
  followed by an 8-bit amplitude field.
* A viewer previews the id (repeatedly) before the real reader consumes it.
* The same framed record is opened on a byte boundary and at non-byte-aligned
  bit offsets.
* A truncated final segment is a confirmed ``ReadError`` with the cursor left
  at the confirmed boundary; re-reading from that boundary reproduces it, and
  independent records are never consumed.

Subcommands:
    check          Run the full correctness replay (default).
    perf           Run N mixed samples and print one JSON measurement line.
    rss-probe      Print the peak RSS after importing bitstring only.
    ab             Alternate the current interpreter with the pristine seed
                   interpreter and enforce the 12 MiB / 90% gates.

The script only uses the installed ``bitstring`` package (no sys.path tricks),
so the same file can be run with the job virtualenv (the fixed workspace) or
the preparation source virtualenv (the pristine seed) for an A/B comparison.
"""

from __future__ import annotations

import argparse
import json
import os
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

import bitstring
from bitstring import Bits, Reader, ReadError

UE = "ue"
SAMPLE_COUNT = 5000
RSS_LIMIT_KIB = 12 * 1024
THROUGHPUT_RETENTION = 0.90


def ue_code(value: int) -> Bits:
    return Bits(f"{UE}={value}")


def make_record(uid: int, amplitude: int) -> Bits:
    return ue_code(uid) + Bits(uint=amplitude, length=8)


def peak_rss_kib() -> float:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is in bytes on macOS/Darwin and in KiB on Linux.
    return value / 1024 if sys.platform == "darwin" else float(value)


class Replay:
    def __init__(self) -> None:
        self.failures: list[str] = []
        self.checks = 0

    def check(self, condition: bool, message: str) -> None:
        self.checks += 1
        if not condition:
            self.failures.append(message)
            print(f"  FAIL  {message}")

    # -- correctness ---------------------------------------------------------

    def aligned_zero_and_positive(self) -> None:
        print("group 1: true zero and complete positive ids at two alignments")
        for offset in (0, 3):
            prefix = Bits.from_zeros(offset) if offset else Bits()
            for uid, amplitude in ((0, 0x11), (0, 0xFF), (1, 0x22),
                                   (7, 0x33), (12, 0x44), (1000, 0x55)):
                record = make_record(uid, amplitude)
                fragment = prefix + record
                reader = Reader(fragment, pos=offset)
                boundary = offset
                code_length = len(ue_code(uid))

                self.check(reader.peek_value(UE) == uid,
                           f"offset={offset} uid={uid}: first preview value")
                self.check(reader.peek_value(UE) == uid,
                           f"offset={offset} uid={uid}: repeated preview value")
                self.check(reader.pos == boundary,
                           f"offset={offset} uid={uid}: preview moved cursor to {reader.pos}")

                self.check(reader.read_value(UE) == uid,
                           f"offset={offset} uid={uid}: consume value")
                self.check(reader.pos == boundary + code_length,
                           f"offset={offset} uid={uid}: id end {reader.pos} != {boundary + code_length}")
                self.check(reader.read_value("u8") == amplitude,
                           f"offset={offset} uid={uid}: next amplitude")
                self.check(reader.pos == boundary + code_length + 8,
                           f"offset={offset} uid={uid}: final pos {reader.pos}")

                standalone = Reader(record)
                self.check(
                    standalone.peek_value(UE) == uid
                    and standalone.read_value(UE) == uid
                    and standalone.read_value("u8") == amplitude,
                    f"offset={offset} uid={uid}: standalone record handle agrees")

    def incomplete_boundaries(self) -> None:
        print("group 2: confirmed-incomplete codes keep the clear boundary")
        for pattern in ("0b00000", "0b0001", "0b00000010"):
            bad_id = Bits(pattern)
            for offset in (0, 3):
                fragment = (Bits.from_zeros(offset) + bad_id) if offset else bad_id
                reader = Reader(fragment, pos=offset)
                boundary = offset

                try:
                    reader.peek_value(UE)
                    raised = False
                except ReadError:
                    raised = True
                self.check(raised, f"{pattern} offset={offset}: preview raises ReadError")
                self.check(reader.pos == boundary,
                           f"{pattern} offset={offset}: preview cursor {reader.pos} != {boundary}")

                for call in (lambda: reader.peek_value(UE), lambda: reader.read_value(UE)):
                    try:
                        call()
                        raised = False
                    except ReadError:
                        raised = True
                    self.check(raised, f"{pattern} offset={offset}: repeated attempt raises")
                    self.check(reader.pos == boundary,
                               f"{pattern} offset={offset}: cursor after retry {reader.pos}")

                fresh = Reader(fragment, pos=offset)
                try:
                    fresh.read_value(UE)
                    raised = False
                except ReadError:
                    raised = True
                self.check(raised and fresh.pos == offset,
                           f"{pattern} offset={offset}: fresh-boundary reread matches")

    def independent_records_and_stream(self) -> None:
        print("group 3: independent records and a healthy prefix + terminal truncation")
        bad = Reader(Bits("0b0001"))
        try:
            bad.peek_value(UE)
        except ReadError:
            pass
        self.check(bad.pos == 0, "framed bad record cursor stays at its boundary")

        good = Reader(make_record(42, 0x7E))
        self.check(good.read_value(UE) == 42 and good.read_value("u8") == 0x7E
                   and good.at_end, "independent healthy record is fully readable")

        archive = (make_record(0, 1) + make_record(7, 2)
                   + make_record(1000, 3) + Bits("0b0001"))
        reader = Reader(archive)
        self.check((reader.read_value(UE), reader.read_value("u8")) == (0, 1), "stream record 1")
        self.check((reader.read_value(UE), reader.read_value("u8")) == (7, 2), "stream record 2")
        self.check((reader.read_value(UE), reader.read_value("u8")) == (1000, 3), "stream record 3")
        boundary = reader.pos
        self.check(reader.remaining == 4, "four truncated bits remain")
        for call in (lambda: reader.peek_value(UE), lambda: reader.read_value(UE)):
            try:
                call()
                raised = False
            except ReadError:
                raised = True
            self.check(raised and reader.pos == boundary,
                       "terminal truncation fails and rolls the cursor back")

    def mixed_batch(self, count: int = SAMPLE_COUNT) -> dict:
        print(f"group 4: {count} mixed small samples (4/5 healthy-ish, 1/5 truncated)")
        started = time.perf_counter()
        digest = 0
        healthy = incomplete = 0
        for index in range(count):
            kind = index % 10
            if kind < 8:
                uid = (0, 1, 2, 3, 7, 8, 15, 16)[kind]
                amplitude = (index * 13) & 0xFF
                record = make_record(uid, amplitude)
                reader = Reader(record)
                self.check(reader.peek_value(UE) == uid, f"mixed {index}: preview") if index < 3 else None
                self.check(reader.read_value(UE) == uid, f"mixed {index}: id") if index < 3 else None
                self.check(reader.read_value("u8") == amplitude, f"mixed {index}: amp") if index < 3 else None
                digest = (digest * 1_000_003 + uid * 256 + amplitude) & 0xFFFFFFFFFFFFFFFF
                healthy += 1
            else:
                reader = Reader(Bits("0b0001"))
                try:
                    reader.peek_value(UE)
                except ReadError:
                    incomplete += 1
                self.check(reader.pos == 0, f"mixed bad {index}: cursor stable") if index < 3 else None
        elapsed = time.perf_counter() - started
        result = {
            "count": count,
            "healthy": healthy,
            "incomplete": incomplete,
            "seconds": elapsed,
            "throughput_per_s": count / elapsed,
            "peak_rss_kib": peak_rss_kib(),
            "digest": f"{digest:016x}",
        }
        self.check(healthy == 4000 and incomplete == 1000, "mixed batch counts 4000/1000")
        self.check(digest == 0xBEBC9C4BE3F417D0, "mixed batch deterministic digest")
        return result

    def run(self) -> int:
        self.aligned_zero_and_positive()
        self.incomplete_boundaries()
        self.independent_records_and_stream()
        batch = self.mixed_batch()
        print(f"\nreplay checks={self.checks} failures={len(self.failures)}")
        print(f"mixed batch: {json.dumps(batch, sort_keys=True)}")
        if self.failures:
            print("RESULT: FAIL")
            for failure in self.failures:
                print(f"  - {failure}")
            return 1
        print("RESULT: ALL ACCEPTANCE CHECKS PASSED")
        return 0


def run_perf(count: int, healthy_only: bool = False) -> int:
    started = time.perf_counter()
    digest = 0
    healthy = incomplete = 0
    for index in range(count):
        kind = index % 10
        if healthy_only or kind < 8:
            uid = (0, 1, 2, 3, 7, 8, 15, 16)[index % 8] if healthy_only \
                else (0, 1, 2, 3, 7, 8, 15, 16)[kind]
            amplitude = (index * 13) & 0xFF
            reader = Reader(make_record(uid, amplitude))
            if reader.peek_value(UE) != uid:
                raise AssertionError("preview mismatch")
            if reader.read_value(UE) != uid or reader.read_value("u8") != amplitude:
                raise AssertionError("consume mismatch")
            digest = (digest * 1_000_003 + uid * 256 + amplitude) & 0xFFFFFFFFFFFFFFFF
            healthy += 1
        else:
            reader = Reader(Bits("0b0001"))
            try:
                reader.peek_value(UE)
            except ReadError:
                incomplete += 1
            if reader.pos != 0:
                raise AssertionError("failed preview moved the cursor")
    elapsed = time.perf_counter() - started
    measurement = {
        "label": os.environ.get("B033_LABEL", "current"),
        "workload": "healthy-only" if healthy_only else "mixed",
        "python": sys.executable,
        "bitstring_file": bitstring.__file__,
        "bitstring_version": getattr(bitstring, "__version__", "unknown"),
        "count": count,
        "healthy": healthy,
        "incomplete": incomplete,
        "seconds": round(elapsed, 6),
        "throughput_per_s": round(count / elapsed, 1),
        "peak_rss_kib": round(peak_rss_kib(), 1),
        "digest": f"{digest:016x}",
    }
    print("B033_PERF " + json.dumps(measurement, sort_keys=True))
    return 0


def run_rss_probe() -> int:
    print("B033_RSS " + json.dumps({
        "python": sys.executable,
        "bitstring_file": bitstring.__file__,
        "import_only_peak_rss_kib": round(peak_rss_kib(), 1),
    }, sort_keys=True))
    return 0


def _default_baseline_python() -> str | None:
    env = os.environ.get("B033_BASELINE_PYTHON")
    if env and Path(env).exists():
        return env
    # Layout of this feedback job: <launch>/jobs/<uid>/workspace/benchmarks/...
    launch_root = Path(__file__).resolve().parents[4]
    candidate = (launch_root / "preparation/sources/scott-griffiths--bitstring"
                 / ".venv/bin/python")
    return str(candidate) if candidate.exists() else None


def _spawn_json(python: str, *args: str) -> dict:
    proc = subprocess.run(
        [python, str(Path(__file__).resolve()), *args],
        capture_output=True, text=True, check=False,
    )
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("B033_PERF "):
            return json.loads(line[len("B033_PERF "):])
        if line.startswith("B033_RSS "):
            return json.loads(line[len("B033_RSS "):])
    raise RuntimeError(f"no measurement from {python} {args}: rc={proc.returncode}\n"
                       f"stdout={proc.stdout[-800:]}\nstderr={proc.stderr[-800:]}")


def run_ab(rounds: int, count: int, healthy_only: bool = False) -> int:
    current_python = sys.executable
    baseline_python = _default_baseline_python()
    workload = "healthy-only" if healthy_only else "mixed"
    print(f"workload            : {workload} ({count} samples)")
    print(f"current interpreter : {current_python}")
    print(f"baseline interpreter: {baseline_python or '(not found; set B033_BASELINE_PYTHON)'}")
    if baseline_python is None:
        print("A/B skipped: pristine seed virtualenv unavailable.")
        return 2

    current_rss = _spawn_json(current_python, "rss-probe")["import_only_peak_rss_kib"]
    baseline_rss = _spawn_json(baseline_python, "rss-probe")["import_only_peak_rss_kib"]

    current_tps: list[float] = []
    baseline_tps: list[float] = []
    current_peak_rss: list[float] = []
    baseline_peak_rss: list[float] = []
    perf_args = ["perf", "--n", str(count)]
    if healthy_only:
        perf_args.append("--healthy-only")
    for round_index in range(rounds):
        # Alternate order to avoid warm-up / scheduling bias.
        order = ((current_python, baseline_python) if round_index % 2 == 0
                 else (baseline_python, current_python))
        for python in order:
            label = "current" if python == current_python else "seed"
            env = dict(os.environ, B033_LABEL=label)
            proc = subprocess.run([python, str(Path(__file__).resolve()), *perf_args],
                                  capture_output=True, text=True, env=env, check=False)
            measurement = None
            for line in reversed(proc.stdout.splitlines()):
                if line.startswith("B033_PERF "):
                    measurement = json.loads(line[len("B033_PERF "):])
            if measurement is None:
                raise RuntimeError(f"perf failed for {python}: {proc.stderr[-800:]}")
            if python == current_python:
                current_tps.append(measurement["throughput_per_s"])
                current_peak_rss.append(measurement["peak_rss_kib"])
            else:
                baseline_tps.append(measurement["throughput_per_s"])
                baseline_peak_rss.append(measurement["peak_rss_kib"])
            print(f"  round={round_index + 1} {label:7s} "
                  f"tps={measurement['throughput_per_s']:9.1f} rss={measurement['peak_rss_kib']:8.1f}KiB "
                  f"bitstring={measurement['bitstring_file']}")

    current_median = statistics.median(current_tps)
    baseline_median = statistics.median(baseline_tps)
    retention = current_median / baseline_median if baseline_median else 0.0
    # Extra RSS attributed to the batch is the workload peak over the import-only
    # peak for the same interpreter; take the median workload peak.
    rss_extra_kib = statistics.median(current_peak_rss) - current_rss
    rss_limit_kib = RSS_LIMIT_KIB

    print("\nA/B summary (median of", rounds, "alternating rounds):")
    print(f"  healthy throughput current={current_median:.1f}/s seed={baseline_median:.1f}/s "
          f"retention={retention:.3%} (gate >= {THROUGHPUT_RETENTION:.0%})")
    print(f"  current import-only RSS={current_rss:.1f}KiB, workload peak median="
          f"{statistics.median(current_peak_rss):.1f}KiB, extra={rss_extra_kib:.1f}KiB "
          f"(gate <= {rss_limit_kib}KiB = 12 MiB)")
    print(f"  seed     import-only RSS={baseline_rss:.1f}KiB, workload peak median="
          f"{statistics.median(baseline_peak_rss):.1f}KiB")

    ok = retention >= THROUGHPUT_RETENTION and rss_extra_kib <= rss_limit_kib
    print("RESULT:", "PERF GATES PASSED" if ok else "PERF GATES FAILED")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("check", help="run the full correctness replay")

    perf = sub.add_parser("perf", help="run N mixed samples and emit a JSON measurement")
    perf.add_argument("--n", type=int, default=SAMPLE_COUNT)
    perf.add_argument("--healthy-only", action="store_true",
                       help="use only complete healthy records (throughput clause)")

    sub.add_parser("rss-probe", help="report import-only peak RSS")

    ab = sub.add_parser("ab", help="A/B against the pristine seed virtualenv and check gates")
    ab.add_argument("--rounds", type=int, default=5)
    ab.add_argument("--n", type=int, default=SAMPLE_COUNT)
    ab.add_argument("--healthy-only", action="store_true",
                    help="compare healthy-only throughput")

    args = parser.parse_args(argv)
    if args.command == "perf":
        return run_perf(args.n, args.healthy_only)
    if args.command == "rss-probe":
        return run_rss_probe()
    if args.command == "ab":
        return run_ab(args.rounds, args.n, args.healthy_only)
    return Replay().run()


if __name__ == "__main__":
    raise SystemExit(main())
