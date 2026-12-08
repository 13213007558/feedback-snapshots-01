"""Acceptance harness for mixed dictionary-frame reconciliation.

This module is shared by ``tests/test_mixed_dict_frames.py`` and the runnable
verification script::

    .venv/bin/python tests/mixed_dict_harness.py

It exercises the same bytes through the one-shot entry point
(``ZstdDecompressor.decompress``) and the streaming entry points
(``stream_reader``, ``read_to_iter``, ``decompressobj``) across many read
granularities, and reconciles every outcome into one of:

* ``ok`` (healthy frame content complete and byte-identical)
* ``missing_dictionary`` (a frame references an unpaired dictionary)
* ``truncated`` (the input ends before the frame completes)

It also drives a receiver-style verified-list loop, checks decompressor state
is isolated across consecutive calls, and measures the extra peak RSS of
streaming decompression of a 32 MiB valid stream in subprocesses for both
production backends (``cext`` and ``cffi``). The memory budget is 16 MiB.
"""

from __future__ import annotations

import io
import json
import os
import resource
import subprocess
import sys
from dataclasses import dataclass
from typing import Any

import zstandard as z

BACKENDS = ("cext", "cffi")
MEMORY_LIMIT_MIB = 16
BIG_DATA_SIZE = 32 * 1024 * 1024

MATRIX_READ_SIZES = (1, 17, 64, 4096, 1 << 16)
MATRIX_READ_CHUNKS = (1, 17, 4096)
ITER_READ_SIZES = (1, 17, 4096)
ITER_WRITE_SIZES = (1, 17, 4096)
DOBJ_CHUNK_SIZES = (1, 7, 64, 4096)
MEMORY_GRANULARITIES = (
    (1, 1),
    (4096, 4096),
    (1 << 16, 1 << 16),
    (1 << 20, 1 << 16),
)


def classify(exc: BaseException) -> str:
    """Map a decompression exception to the stable reconciliation category."""
    try:
        return z.classify_decompression_error(exc)
    except AttributeError:  # pragma: no cover - older package fallback
        message = str(exc).lower()
        if "dictionary mismatch" in message or "dictionary wrong" in message:
            return z.DECOMPRESS_MISSING_DICTIONARY
        if (
            "did not decompress full frame" in message
            or "error determining content size" in message
            or "truncat" in message
        ):
            return z.DECOMPRESS_TRUNCATED
        return z.DECOMPRESS_ERROR


def _corpus(seed: int, samples: int = 2500) -> list[bytes]:
    base = "log-record-%d " % seed + "field{}=value ".format(seed) * 10
    return [(base + ("q" * (i % 61))).encode() for i in range(samples)]


@dataclass
class Fixtures:
    dict_one: z.ZstdCompressionDict
    dict_two: z.ZstdCompressionDict
    payload_one: bytes
    payload_two: bytes
    payload_free: bytes
    frame_one: bytes
    frame_two: bytes
    frame_free: bytes
    ctx_one: z.ZstdDecompressor
    cut_deep_one: int
    cut_deep_two: int

    @property
    def log_missing_dict(self) -> bytes:
        """Healthy frame 1 (dict one) followed by frame 2 (dict two, unpaired)."""
        return self.frame_one + self.frame_two

    @property
    def log_truncated_second(self) -> bytes:
        """Healthy frame 1 followed by a truncated second dict-one frame."""
        return self.frame_one + self.frame_one[: self.cut_deep_one]


_FIXTURES: Fixtures | None = None


def build_fixtures() -> Fixtures:
    global _FIXTURES
    if _FIXTURES is not None:
        return _FIXTURES

    dict_one = z.train_dictionary(16384, _corpus(11), dict_id=0x1001)
    dict_two = z.train_dictionary(16384, _corpus(22), dict_id=0x2002)

    payload_one = (b"frame-one healthy payload line " + b"alpha" * 4000) * 40
    payload_two = (b"frame-two other dictionary payload " + b"beta" * 4000) * 40
    payload_free = (b"dictionary-free stream payload " + b"gamma" * 4000) * 40

    frame_one = z.ZstdCompressor(dict_data=dict_one, level=6).compress(payload_one)
    frame_two = z.ZstdCompressor(dict_data=dict_two, level=6).compress(payload_two)
    frame_free = z.ZstdCompressor(level=3).compress(payload_free)

    _FIXTURES = Fixtures(
        dict_one=dict_one,
        dict_two=dict_two,
        payload_one=payload_one,
        payload_two=payload_two,
        payload_free=payload_free,
        frame_one=frame_one,
        frame_two=frame_two,
        frame_free=frame_free,
        ctx_one=z.ZstdDecompressor(dict_data=dict_one),
        cut_deep_one=max(8, len(frame_one) * 3 // 5),
        cut_deep_two=max(8, len(frame_two) * 3 // 5),
    )
    return _FIXTURES


# ---------------------------------------------------------------------------
# Entry-point drivers. Each returns (category, output_bytes_or_None, detail).
# ---------------------------------------------------------------------------


def run_oneshot(seg: bytes, ctx: z.ZstdDecompressor) -> tuple[str, bytes | None, str]:
    try:
        return z.DECOMPRESS_OK, ctx.decompress(seg), ""
    except z.ZstdError as exc:
        return classify(exc), None, str(exc)


def run_reader(
    seg: bytes,
    ctx: z.ZstdDecompressor,
    read_size: int,
    read_chunk: int,
    read_across_frames: bool = False,
) -> tuple[str, bytes | None, str]:
    reader = ctx.stream_reader(
        io.BytesIO(seg),
        read_size=read_size,
        read_across_frames=read_across_frames,
    )
    out = bytearray()
    try:
        while True:
            chunk = reader.read(read_chunk)
            if not chunk:
                break
            out += chunk
        return z.DECOMPRESS_OK, bytes(out), ""
    except z.ZstdError as exc:
        return classify(exc), bytes(out), str(exc)
    finally:
        reader.close()


def run_iter(
    seg: bytes, ctx: z.ZstdDecompressor, read_size: int, write_size: int
) -> tuple[str, bytes | None, str]:
    out = bytearray()
    try:
        for chunk in ctx.read_to_iter(
            io.BytesIO(seg), read_size=read_size, write_size=write_size
        ):
            out += chunk
        return z.DECOMPRESS_OK, bytes(out), ""
    except z.ZstdError as exc:
        return classify(exc), bytes(out), str(exc)


def run_decompressobj(
    seg: bytes, ctx: z.ZstdDecompressor, chunk_size: int, across: bool = True
) -> tuple[str, bytes | None, str]:
    obj = ctx.decompressobj(read_across_frames=across)
    out = bytearray()
    try:
        for start in range(0, len(seg), chunk_size):
            out += obj.decompress(seg[start : start + chunk_size])
        out += obj.flush()
        return z.DECOMPRESS_OK, bytes(out), ""
    except z.ZstdError as exc:
        return classify(exc), bytes(out), str(exc)


def _check(
    failures: list[str],
    case: str,
    entry: str,
    granularity: str,
    expected: str,
    result: tuple[str, bytes | None, str],
    expected_output: bytes | None = None,
    require_output: bool = True,
) -> None:
    category, output, detail = result
    if category != expected:
        failures.append(
            f"{case}/{entry}[{granularity}]: expected {expected}, got {category} "
            f"({detail})"
        )
        return
    if expected == z.DECOMPRESS_OK and require_output and expected_output is not None:
        if output != expected_output:
            failures.append(
                f"{case}/{entry}[{granularity}]: content mismatch "
                f"(got {len(output or b'')} bytes, expected {len(expected_output)})"
            )


def matrix_failures() -> list[str]:
    """Run the full reconciliation matrix against the active backend."""
    fx = build_fixtures()
    failures: list[str] = []
    md = z.DECOMPRESS_MISSING_DICTIONARY
    tr = z.DECOMPRESS_TRUNCATED
    ok = z.DECOMPRESS_OK

    segments = [
        ("ok_dict_one", fx.frame_one, ok, fx.payload_one, fx.ctx_one),
        ("ok_dict_free", fx.frame_free, ok, fx.payload_free, fx.ctx_one),
        ("missing_dict_frame_two", fx.frame_two, md, None, fx.ctx_one),
        ("truncated_deep_frame_one", fx.frame_one[: fx.cut_deep_one], tr, None, fx.ctx_one),
        ("truncated_header_frame_one", fx.frame_one[:6], tr, None, fx.ctx_one),
        (
            "truncated_deep_frame_two_header",
            fx.frame_two[: fx.cut_deep_two],
            md,
            None,
            fx.ctx_one,
        ),
    ]

    for name, seg, expected, want, ctx in segments:
        _check(failures, name, "decompress", "-", expected, run_oneshot(seg, ctx), want)

        for read_size in MATRIX_READ_SIZES:
            for read_chunk in MATRIX_READ_CHUNKS:
                result = run_reader(seg, ctx, read_size, read_chunk)
                _check(
                    failures, name, "stream_reader",
                    f"read_size={read_size},read={read_chunk}",
                    expected, result, want,
                )

        for read_size in ITER_READ_SIZES:
            for write_size in ITER_WRITE_SIZES:
                result = run_iter(seg, ctx, read_size, write_size)
                _check(
                    failures, name, "read_to_iter",
                    f"read_size={read_size},write_size={write_size}",
                    expected, result, want,
                )

        for chunk_size in list(DOBJ_CHUNK_SIZES) + [len(seg) or 1]:
            result = run_decompressobj(seg, ctx, chunk_size)
            _check(
                failures, name, "decompressobj", f"chunk={chunk_size}",
                expected, result, want,
            )

    # Whole mixed logs through the crossing streaming entries. The failing
    # second frame must be classified exactly like the per-frame one-shot.
    for granularity, result in [
        ("rs=4096,rc=4096", run_reader(fx.log_missing_dict, fx.ctx_one, 4096, 4096)),
        ("rs=1,rc=1", run_reader(fx.log_missing_dict, fx.ctx_one, 1, 1)),
        ("rs=4096,rc=-1(readall)", run_reader(fx.log_missing_dict, fx.ctx_one, 4096, -1)),
        ("rs=4096,ws=4096", run_iter(fx.log_missing_dict, fx.ctx_one, 4096, 4096)),
        ("rs=1,ws=1", run_iter(fx.log_missing_dict, fx.ctx_one, 1, 1)),
        ("chunk=64", run_decompressobj(fx.log_missing_dict, fx.ctx_one, 64)),
    ]:
        _check(
            failures, "log_missing_dict", "streaming",
            granularity, md, result, require_output=False,
        )

    for granularity, result in [
        ("rs=4096,rc=4096", run_reader(fx.log_truncated_second, fx.ctx_one, 4096, 4096)),
        ("rs=1,rc=17", run_reader(fx.log_truncated_second, fx.ctx_one, 1, 17)),
        ("rs=4096,ws=4096", run_iter(fx.log_truncated_second, fx.ctx_one, 4096, 4096)),
        ("rs=1,ws=1", run_iter(fx.log_truncated_second, fx.ctx_one, 1, 1)),
        ("chunk=64", run_decompressobj(fx.log_truncated_second, fx.ctx_one, 64)),
    ]:
        _check(
            failures, "log_truncated_second", "streaming", granularity,
            tr, result, require_output=False,
        )

    failures.extend(verified_list_and_reuse_checks(fx))
    return failures


def verified_list_and_reuse_checks(fx: Fixtures) -> list[str]:
    """Receiver frame-relay: verified list only keeps complete healthy frames;
    consecutive failing calls never poison the next dictionary-free stream."""
    failures: list[str] = []
    ok = z.DECOMPRESS_OK
    md = z.DECOMPRESS_MISSING_DICTIONARY
    tr = z.DECOMPRESS_TRUNCATED

    # Frame plan as a receiver with a dictionary registry would process it.
    plan = [
        ("frame_one", fx.frame_one, fx.ctx_one, ok, fx.payload_one),
        ("frame_two_missing_dict", fx.frame_two, fx.ctx_one, md, None),
        ("frame_one_truncated", fx.frame_one[: fx.cut_deep_one], fx.ctx_one, tr, None),
        ("frame_free_after", fx.frame_free, fx.ctx_one, ok, fx.payload_free),
    ]

    verified: list[tuple[str, bytes]] = []
    for frame_id, seg, ctx, expected, want in plan:
        category, output, detail = run_oneshot(seg, ctx)
        if category != expected:
            failures.append(
                f"verified-list {frame_id}: expected {expected}, got {category} ({detail})"
            )
            continue
        if expected == ok:
            if output != want:
                failures.append(f"verified-list {frame_id}: content incomplete")
            else:
                verified.append((frame_id, output))

    if [frame_id for frame_id, _ in verified] != ["frame_one", "frame_free_after"]:
        failures.append(
            f"verified list contains failed/partial frames: {[fid for fid, _ in verified]}"
        )
    if any(content != expected for (fid, content), (_, expected) in
           zip(verified, [("frame_one", fx.payload_one), ("frame_free_after", fx.payload_free)])):
        failures.append("verified list content mismatch")

    # Consecutive calls on the SAME decompressor instance: mixed failure then
    # a clean dictionary-free stream, repeated through every entry point.
    for iteration in range(3):
        category, _, detail = run_reader(fx.log_missing_dict, fx.ctx_one, 4096, 4096)
        if category != md:
            failures.append(f"reuse iter {iteration}: mixed stream expected {md}, got {category}")

        checks = [
            ("decompress", run_oneshot(fx.frame_free, fx.ctx_one), fx.payload_free),
            ("stream_reader", run_reader(fx.frame_free, fx.ctx_one, 4096, 4096), fx.payload_free),
            ("read_to_iter", run_iter(fx.frame_free, fx.ctx_one, 4096, 4096), fx.payload_free),
            ("decompressobj", run_decompressobj(fx.frame_free, fx.ctx_one, 128), fx.payload_free),
        ]
        for entry, result, want in checks:
            category, output, detail = result
            if category != ok or output != want:
                failures.append(
                    f"reuse iter {iteration} {entry}: clean dict-free stream "
                    f"affected (category={category}, match={output == want if output is not None else False}, "
                    f"detail={detail})"
                )

    # A fresh decompressor with no dictionary must decode the dict-free stream
    # independently of the dictionary-bound context.
    fresh = z.ZstdDecompressor()
    category, output, detail = run_reader(fx.frame_free, fresh, 1, 1)
    if category != ok or output != fx.payload_free:
        failures.append(f"fresh no-dict reader failed: {category} {detail}")

    return failures


# ---------------------------------------------------------------------------
# Subprocess memory observation for the 32 MiB streaming budget.
# ---------------------------------------------------------------------------


def _rss_peak_kib() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":  # ru_maxrss is bytes on macOS
        return peak / 1024.0
    return float(peak)  # KiB on Linux


def memory_child(read_size: int, read_chunk: int) -> dict[str, Any]:
    payload = (b"2026-12-08 job-74769 mixed-frame memory budget line padding " *
               (BIG_DATA_SIZE // 56 + 1))[:BIG_DATA_SIZE]
    frame = z.ZstdCompressor(level=3).compress(payload)

    peak_before = _rss_peak_kib()

    dctx = z.ZstdDecompressor()
    reader = dctx.stream_reader(io.BytesIO(frame), read_size=read_size)
    total = 0
    try:
        while True:
            chunk = reader.read(read_chunk)
            if not chunk:
                break
            total += len(chunk)
    finally:
        reader.close()

    peak_after = _rss_peak_kib()
    return {
        "backend": z.backend,
        "read_size": read_size,
        "read_chunk": read_chunk,
        "payload_bytes": len(payload),
        "frame_bytes": len(frame),
        "drained_bytes": total,
        "content_complete": total == BIG_DATA_SIZE,
        "peak_before_kib": round(peak_before, 1),
        "peak_after_kib": round(peak_after, 1),
        "extra_kib": round(max(0.0, peak_after - peak_before), 1),
        "limit_kib": MEMORY_LIMIT_MIB * 1024,
        "within_limit": max(0.0, peak_after - peak_before) <= MEMORY_LIMIT_MIB * 1024,
    }


def _run_child(args: list[str], policy: str) -> dict[str, Any]:
    env = dict(os.environ)
    env["PYTHON_ZSTANDARD_IMPORT_POLICY"] = policy
    env["PYTHONPATH"] = os.pathsep.join(
        [os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
         env.get("PYTHONPATH", "")]
    )
    proc = subprocess.run(
        [sys.executable, os.path.abspath(__file__), *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"child {args} under policy={policy} failed ({proc.returncode}):\n"
            f"stdout={proc.stdout[-2000:]}\nstderr={proc.stderr[-4000:]}"
        )
    for line in reversed(proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    raise RuntimeError(f"no JSON report from child: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")


def measure_memory_budget() -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    for policy in BACKENDS:
        for read_size, read_chunk in MEMORY_GRANULARITIES:
            report = _run_child(
                ["--child-memory", str(read_size), str(read_chunk)], policy
            )
            reports.append(report)
    return reports


def run_cross_backend_matrix() -> list[dict[str, Any]]:
    reports = []
    for policy in BACKENDS:
        report = _run_child(["--child-matrix"], policy)
        reports.append(report)
    return reports


def _main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--child-matrix":
        failures = matrix_failures()
        print(json.dumps({"backend": z.backend, "failures": failures}, ensure_ascii=False))
        return 1 if failures else 0

    if len(sys.argv) >= 4 and sys.argv[1] == "--child-memory":
        read_size = int(sys.argv[2])
        read_chunk = int(sys.argv[3])
        print(json.dumps(memory_child(read_size, read_chunk), ensure_ascii=False))
        return 0

    print(f"zstandard backend in-process: {z.backend}")
    failures = matrix_failures()
    if failures:
        print("IN-PROCESS MATRIX FAILURES:")
        for failure in failures:
            print("  -", failure)
    else:
        print("in-process reconciliation matrix: PASS")

    print("\nCross-backend matrix (subprocesses):")
    cross = run_cross_backend_matrix()
    cross_ok = True
    for report in cross:
        status = "PASS" if not report["failures"] else "FAIL"
        print(f"  backend={report['backend']}: {status} ({len(report['failures'])} failures)")
        for failure in report["failures"]:
            print("    -", failure)
        cross_ok = cross_ok and not report["failures"]

    print(f"\nMemory budget ({BIG_DATA_SIZE // (1024 * 1024)} MiB data, "
          f"extra limit {MEMORY_LIMIT_MIB} MiB, subprocess peak RSS):")
    memory_reports = measure_memory_budget()
    memory_ok = True
    for report in memory_reports:
        ok = report["within_limit"] and report["content_complete"]
        memory_ok = memory_ok and ok
        print(
            f"  backend={report['backend']:<5} rs={report['read_size']:>8} "
            f"rc={report['read_chunk']:>8} extra={report['extra_kib']:>8.1f} KiB "
            f"peak={report['peak_after_kib']:>9.0f} KiB complete={report['content_complete']} "
            f"{'PASS' if ok else 'FAIL'}"
        )

    print("\nACCEPTANCE:", "PASS" if (not failures and cross_ok and memory_ok) else "FAIL")
    return 0 if (not failures and cross_ok and memory_ok) else 1


if __name__ == "__main__":
    raise SystemExit(_main())
