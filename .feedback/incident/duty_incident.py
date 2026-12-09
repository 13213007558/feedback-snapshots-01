#!/usr/bin/env python3
"""Duty-page Loguru exception-chain incident acceptance harness.

Runs the three evidence segments required by FB-20261209-SS-R05 in one process:

1. stack sampling of the exception storm (where the CPU actually goes);
2. the real structure persisted by a Loguru file sink, including lookup by
   business number and the layer at which a chain failed;
3. business latency under doubled exception traffic (normal requests must
   have zero failures and P99 < 50 ms).

The harness only uses the public Loguru API with default formatting options,
so it can be executed against either the fixed worktree or a pristine
upstream source tree placed on ``PYTHONPATH`` for a before/after comparison.

Exit code is 0 when every gate passes (or when ``--no-require-gates`` is set,
which is used for the baseline measurement). A JSON receipt is printed between
``===R05-RECEIPT===`` markers and can also be written with ``--out``.
"""

import argparse
import json
import platform
import random
import re
import resource
import sys
import tempfile
import threading
import time
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import loguru
from loguru import logger

LAYERS = ("database", "repository", "service", "controller", "batch")
RECEIPT_BEGIN = "===R05-RECEIPT==="
RECEIPT_END = "===END R05-RECEIPT==="


class BusinessError(RuntimeError):
    def __init__(self, layer, biz_no, detail, code="BIZ-FAILURE"):
        self.layer = layer
        self.biz_no = biz_no
        self.code = code
        super().__init__(
            "[%s] biz_no=%s layer=%s code=%s: %s"
            % (layer, biz_no, layer, code, detail)
        )


def root_failure(biz_no):
    raise BusinessError(
        "database", biz_no, "deadlock detected on orders primary key", code="DB-DEADLOCK"
    )


def wrap_stage(stage, biz_no, step, cause):
    raise BusinessError(
        stage,
        biz_no,
        "stage %d rejected the batch item" % step,
        code="LAYER-%s-%03d" % (stage.upper()[:3], step),
    ) from cause


def build_chain(biz_no, depth):
    """Build one business request's layered cause chain (same biz on every node)."""
    try:
        root_failure(biz_no)
    except BusinessError as root:
        cause = root

    for step in range(depth):
        stage = LAYERS[step % len(LAYERS)]
        try:
            wrap_stage(stage, biz_no, step, cause)
        except BusinessError as wrapped:
            cause = wrapped

    return cause


def percentile(values, percent):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, min(len(ordered), int((percent / 100.0) * len(ordered) + 0.999999)))
    return ordered[rank - 1]


def classify_frame(frame, harness_path):
    category = "other"
    key = frame.f_code.co_name
    current = frame
    while current is not None:
        filename = current.f_code.co_filename
        if "loguru/_better_exceptions.py" in filename:
            return "exception_formatting", current.f_code.co_name
        if "loguru/_handler.py" in filename:
            category = "handler_io"
            key = current.f_code.co_name
        elif filename == harness_path or filename.endswith("duty_incident.py"):
            category = "business_workload"
            key = current.f_code.co_name
        current = current.f_back
    return category, key


def format_stack(frame, limit=10):
    lines = []
    depth = 0
    current = frame
    while current is not None and depth < limit:
        code = current.f_code
        lines.append(
            '  File "%s", line %d, in %s'
            % (code.co_filename, current.f_lineno, code.co_name)
        )
        current = current.f_back
        depth += 1
    return "\n".join(lines)


class StackSampler(threading.Thread):
    def __init__(self, harness_path, interval_ms):
        super().__init__(daemon=True, name="r05-stack-sampler")
        self.harness_path = harness_path
        self.interval = interval_ms / 1000.0
        self.stop_event = threading.Event()
        self.counts = Counter()
        self.traces = {}
        self.samples = 0

    def run(self):
        while not self.stop_event.is_set():
            for frame in sys._current_frames().values():
                self.samples += 1
                category, key = classify_frame(frame, self.harness_path)
                self.counts[(category, key)] += 1
                if (category, key) not in self.traces:
                    self.traces[(category, key)] = format_stack(frame)
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
        self.join(timeout=5)


def parse_records(text):
    pattern = re.compile(r"(?=^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}\|)", re.M)
    return [chunk for chunk in pattern.split(text) if chunk.strip()]


def record_block_for(records, biz_no):
    for record in records:
        first_line = record.splitlines()[0] if record.splitlines() else ""
        if ("biz=%s|" % biz_no) in first_line:
            return record
    for record in records:
        if biz_no in record:
            return record
    return ""


def run_load(args, log_path):
    logger.remove()
    handler_id = logger.add(
        str(log_path),
        format="{time:YYYY-MM-DD HH:mm:ss.SSS}|{level}|biz={extra[biz_no]}|{message}",
        colorize=False,
        diagnose=True,
        catch=False,
        encoding="utf-8",
    )

    harness_path = str(Path(__file__).resolve())
    sampler = StackSampler(harness_path, args.sample_ms)

    jobs = [("normal", index) for index in range(args.normal)]
    jobs += [("error", index) for index in range(args.errors)]
    random.Random(20261209).shuffle(jobs)

    normal_latencies = []
    error_latencies = []
    failures = {"normal": 0, "error": 0}
    failure_details = []
    latency_lock = threading.Lock()

    def handle(job):
        kind, index = job
        if kind == "normal":
            biz_no = "BIZ-NORMAL-%05d" % index
            started = time.perf_counter()
            try:
                total = 0
                for value in range(2000):
                    total += (value * 7) % 13
                bound = logger.bind(biz_no=biz_no)
                bound.info("normal request processed checksum=%d", total)
                elapsed_ms = (time.perf_counter() - started) * 1000.0
                with latency_lock:
                    normal_latencies.append(elapsed_ms)
                return True, elapsed_ms, None
            except Exception as error:  # counted and reported as a business failure
                with latency_lock:
                    failures["normal"] += 1
                failure_details.append("normal %s: %r" % (biz_no, error))
                return False, (time.perf_counter() - started) * 1000.0, repr(error)

        biz_no = "BIZ-STORM-%05d" % index
        started = time.perf_counter()
        try:
            chain = build_chain(biz_no, args.depth)
            bound = logger.bind(biz_no=biz_no)
            try:
                raise chain
            except BusinessError:
                bound.exception("layered batch failure for business %s" % biz_no)
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            with latency_lock:
                error_latencies.append(elapsed_ms)
            return True, elapsed_ms, None
        except Exception as error:  # counted and reported
            with latency_lock:
                failures["error"] += 1
            failure_details.append("error %s: %r" % (biz_no, error))
            return False, (time.perf_counter() - started) * 1000.0, repr(error)

    # A small ordinary chain logged before the storm: the "normal error" case
    # whose complete chain must remain intact and lookup-able by business number.
    lookup_biz = "BIZ-LOOKUP-007"
    try:
        lookup_chain = build_chain(lookup_biz, 4)
        try:
            raise lookup_chain
        except BusinessError:
            logger.bind(biz_no=lookup_biz).exception(
                "single business failure with a complete ordinary chain"
            )
    except Exception as error:
        failure_details.append("lookup setup: %r" % error)

    rusage_before = resource.getrusage(resource.RUSAGE_SELF)
    wall_started = time.perf_counter()
    sampler.start()

    with ThreadPoolExecutor(max_workers=args.workers, thread_name_prefix="r05-worker") as pool:
        results = list(pool.map(handle, jobs))

    sampler.stop()
    wall_seconds = time.perf_counter() - wall_started
    rusage_after = resource.getrusage(resource.RUSAGE_SELF)

    logger.remove(handler_id)

    cpu_seconds = (
        (rusage_after.ru_utime + rusage_after.ru_stime)
        - (rusage_before.ru_utime + rusage_before.ru_stime)
    )

    latency = {
        "normal": {
            "count": len(normal_latencies),
            "p50_ms": round(percentile(normal_latencies, 50), 3),
            "p95_ms": round(percentile(normal_latencies, 95), 3),
            "p99_ms": round(percentile(normal_latencies, 99), 3),
            "max_ms": round(max(normal_latencies, default=0.0), 3),
        },
        "error": {
            "count": len(error_latencies),
            "p50_ms": round(percentile(error_latencies, 50), 3),
            "p95_ms": round(percentile(error_latencies, 95), 3),
            "p99_ms": round(percentile(error_latencies, 99), 3),
            "max_ms": round(max(error_latencies, default=0.0), 3),
        },
    }

    top_samples = [
        {"category": category, "key": key, "samples": count}
        for (category, key), count in sampler.counts.most_common(12)
    ]
    traces = {
        "%s/%s" % (category, key): trace_text
        for (category, key), trace_text in list(sampler.traces.items())[:8]
    }

    return {
        "wall_seconds": round(wall_seconds, 3),
        "cpu_seconds": round(cpu_seconds, 3),
        "cpu_utilization": round(cpu_seconds / wall_seconds, 2) if wall_seconds else 0,
        "sampled_frames": sampler.samples,
        "top_samples": top_samples,
        "representative_traces": traces,
        "latency_ms": latency,
        "failures": failures,
        "failure_details": failure_details[:10],
        "results_ok": sum(1 for ok, _ms, _err in results if ok),
    }


def inspect_persisted(log_path, args):
    text = Path(log_path).read_text(encoding="utf-8")
    records = parse_records(text)

    lookup_biz = "BIZ-LOOKUP-007"
    lookup_block = record_block_for(records, lookup_biz)
    # Node headers are the authoritative layer sequence; diagnose annotation
    # arrows may embed ``repr(cause)`` strings that mention outer layers too.
    header_layers = re.findall(
        r"^BusinessError: \[([a-z]+)\] biz_no=%s" % re.escape(lookup_biz),
        lookup_block,
        flags=re.MULTILINE,
    )
    expected_wrap_layers = ["database", "repository", "service", "controller"]
    lookup_complete = (
        bool(lookup_block)
        and len(header_layers) == 5
        and header_layers[-4:] == expected_wrap_layers
        and lookup_block.count(lookup_biz) >= 4
        and "Loguru exception-chain boundary" not in lookup_block
    )

    storm_biz = "BIZ-STORM-00000"
    storm_block = record_block_for(records, storm_biz)
    storm_marker = "Loguru exception-chain boundary" in storm_block
    storm_biz_occurrences = storm_block.count(storm_biz)
    storm_bounded = len(storm_block) < args.max_record_bytes
    storm_attribution = (
        storm_marker
        and storm_bounded
        and storm_biz_occurrences >= args.min_biz_occurrences
        and "layer=database" in storm_block
        and "layer=batch" in storm_block
    )

    return {
        "path": str(log_path),
        "bytes": len(text.encode("utf-8")),
        "records": len(records),
        "lookup": {
            "biz": lookup_biz,
            "block_bytes": len(lookup_block.encode("utf-8")),
            "complete_ordered_chain": lookup_complete,
            "header_layers": header_layers,
            "biz_occurrences": lookup_block.count(lookup_biz),
        },
        "storm": {
            "biz": storm_biz,
            "block_bytes": len(storm_block.encode("utf-8")),
            "boundary_marker": storm_marker,
            "biz_occurrences": storm_biz_occurrences,
            "under_record_byte_cap": storm_bounded,
            "root_and_outer_layers_present": "layer=database" in storm_block
            and "layer=batch" in storm_block,
            "attribution_ok": storm_attribution,
        },
        "gates": {
            "lookup_chain_complete": lookup_complete,
            "storm_bounded_attribution": storm_attribution,
        },
    }


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="fixed")
    parser.add_argument("--normal", type=int, default=240)
    parser.add_argument("--errors", type=int, default=480, help="2x the normal count by default")
    parser.add_argument("--depth", type=int, default=160)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--sample-ms", type=float, default=2.0)
    parser.add_argument("--p99-limit-ms", type=float, default=50.0)
    parser.add_argument("--max-record-bytes", type=int, default=200_000)
    parser.add_argument("--min-biz-occurrences", type=int, default=80)
    parser.add_argument("--out", default="")
    parser.add_argument("--no-require-gates", action="store_true")
    parser.add_argument("--quick", action="store_true", help="smaller scale for smoke runs")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.quick:
        args.normal = 40
        args.errors = 80
        args.depth = 80
        args.workers = 4

    log_dir = Path(tempfile.mkdtemp(prefix="r05-duty-"))
    log_path = log_dir / "duty-exception-chain.log"

    load = run_load(args, log_path)
    persisted = inspect_persisted(log_path, args)

    normal_p99 = load["latency_ms"]["normal"]["p99_ms"]
    gates = dict(persisted["gates"])
    gates["normal_zero_failure"] = load["failures"]["normal"] == 0
    gates["normal_p99_under_limit"] = normal_p99 < args.p99_limit_ms
    gates["all_jobs_completed"] = load["failures"]["error"] == 0

    receipt = {
        "tag": args.tag,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "loguru_file": loguru.__file__,
        "loguru_version": getattr(loguru, "__version__", "unknown"),
        "params": {
            "normal": args.normal,
            "errors": args.errors,
            "error_to_normal_ratio": round(args.errors / max(args.normal, 1), 2),
            "depth": args.depth,
            "workers": args.workers,
            "sample_ms": args.sample_ms,
            "p99_limit_ms": args.p99_limit_ms,
        },
        "load": load,
        "persisted": persisted,
        "gates": gates,
        "ok": all(gates.values()),
    }

    receipt_text = json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True)
    print(RECEIPT_BEGIN)
    print(receipt_text)
    print(RECEIPT_END)

    print(
        "SUMMARY tag=%s normal_p99=%.3fms (limit %.0fms) normal_failures=%d "
        "error_failures=%d wall=%.2fs cpu_util=%.2f log_bytes=%d gates=%s"
        % (
            args.tag,
            normal_p99,
            args.p99_limit_ms,
            load["failures"]["normal"],
            load["failures"]["error"],
            load["wall_seconds"],
            load["cpu_utilization"],
            persisted["bytes"],
            ",".join("%s=%s" % (key, value) for key, value in gates.items()),
        )
    )

    if args.out:
        Path(args.out).write_text(receipt_text + "\n", encoding="utf-8")

    if args.no_require_gates:
        return 0
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(2)
