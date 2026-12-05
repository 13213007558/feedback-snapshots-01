#!/usr/bin/env python
"""Fixed-size local capacity drill for html5lib per-request budgets.

This drill answers the capacity-planning question behind sharing one worker
pool between the document-preview batch and ordinary parse traffic:

1. Two *equal-length* ordinary HTML documents (``DOC_SIZE`` bytes each) are
   parsed with a small fixed chunk size:
     - ``plain``: a normal document with no late encoding declaration, so the
       tokenizer makes one pass;
     - ``reread``: the same size with a ``<meta charset="utf-8">`` placed
       beyond the 1024-byte encoding-prescan window.  Detection therefore
       starts from the default encoding and the real meta triggers
       ``changeEncoding`` + ``_ReparseException``: the stream is rewound from
       the meter cache and the tokenizer makes a second full pass.
2. A :class:`CountingStream` sits at the innermost IO layer and counts every
   physical ``read()``; the html5lib meter independently counts physical
   source bytes (cache re-reads excluded) and tokenizer-processed characters.
   The drill cross-checks the two byte totals.
3. Each of the two budgets is lowered step by step.  The expected stage of
   every trip is pinned: read limits stop at ``encoding_probe`` (BOM/prescan
   reads) or ``source_read`` (chunked parsing reads); process limits stop at
   ``tokenize``.  Violation records must retain ``used`` and ``stage``.
4. The same ``HTMLParser`` worker is reused after failed requests; the next
   full-page and fragment requests return correct nodes and accumulate
   completely independent usage.

Run from the repository root with the project interpreter::

    .venv/bin/python benchmarks/capacity_drill.py
    .venv/bin/python benchmarks/capacity_drill.py --report /tmp/capacity-report.json

The process exits non-zero if any check fails.  Only the standard library and
html5lib are required (no pytest, no chardet).
"""

from __future__ import absolute_import, division, unicode_literals

import argparse
import io
import json
import os
import sys

sys.path[0:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")]

import html5lib  # noqa: E402
from html5lib import Budget, BudgetExceeded, Usage  # noqa: E402
from html5lib.limits import (  # noqa: E402
    STAGE_ENCODING_PROBE,
    STAGE_SOURCE_READ,
    STAGE_TOKENIZE,
)

# ---------------------------------------------------------------------------
# Fixed drill parameters (the exercise is intentionally small and fixed-size)
# ---------------------------------------------------------------------------
DOC_SIZE = 4096          # exact byte length of both inputs
CHUNK_SIZE = 64          # small fixed block size for chunked IO
META_TAG = '<meta charset="utf-8">'
PRESCAN_WINDOW = 1024    # html5lib HTMLBinaryInputStream.numBytesMeta

PLAIN_MARKER = "row 0059"
REREAD_MARKER = "row 0059"
REUSE_FULL_MARKER = "AFTER-FAILURE-OK"
REUSE_FRAGMENT_MARKER = "FRAGMENT-REUSE-OK"


class CountingStream(io.BytesIO):
    """Innermost countable byte stream: records every physical ``read``.

    This is the ground-truth IO counter for the drill.  It behaves like a
    regular ``BytesIO`` (seekable) but keeps ``read_calls`` and
    ``counted_bytes`` for every bytes returned to its caller.  The metering
    cache in front of it means rewound re-reads never reach this stream.
    """

    def __init__(self, data):
        super(CountingStream, self).__init__(data)
        self.read_calls = 0
        self.counted_bytes = 0
        self.read_sizes = []

    def read(self, size=-1):
        data = super(CountingStream, self).read(size)
        self.read_calls += 1
        self.counted_bytes += len(data)
        self.read_sizes.append((size, len(data)))
        return data


def build_document(with_meta):
    """Build one of the two equal-length ordinary drill documents.

    The optional meta tag is inserted right after a long ``<title>`` filler so
    its start offset is beyond the fixed 1024-byte encoding prescan window.
    The plain document compensates with extra title filler, keeping the total
    byte length exactly ``DOC_SIZE``.
    """
    head_start = b"<!DOCTYPE html><html><head><title>"
    title_end = b"</title>"
    head_end = b"</head><body>"
    body_end = b"</body></html>"
    rows = b"".join(
        ("<p>row %04d 0123456789 padding</p>" % index).encode("ascii")
        for index in range(60)
    )
    meta = META_TAG.encode("ascii")

    fixed_without_padding = (
        len(head_start) + len(title_end) + len(head_end)
        + len(rows) + len(body_end)
    )

    if with_meta:
        filler = DOC_SIZE - fixed_without_padding - len(meta)
        document = (
            head_start + b"x" * filler + title_end + meta
            + head_end + rows + body_end
        )
    else:
        filler = DOC_SIZE - fixed_without_padding
        document = head_start + b"x" * filler + title_end + head_end + rows + body_end

    assert len(document) == DOC_SIZE, (len(document), DOC_SIZE)
    return document


# ---------------------------------------------------------------------------
# Tiny check/report harness
# ---------------------------------------------------------------------------
class DrillReport(object):
    def __init__(self):
        self.checks = []
        self.runs = []

    def check(self, name, condition, detail=""):
        self.checks.append({"name": name, "ok": bool(condition), "detail": detail})
        status = "PASS" if condition else "FAIL"
        print("  [%s] %s%s" % (status, name, (" -- " + detail) if detail else ""))
        return bool(condition)

    def record_run(self, name=None, **payload):
        payload.setdefault("label", name)
        self.runs.append(payload)

    @property
    def passed(self):
        return all(item["ok"] for item in self.checks)


def run_parse(worker, document, budget=None, usage=None, fragment=False,
               chunk_size=CHUNK_SIZE, label="request"):
    """Run one request on the shared worker; return a structured run record."""
    source = CountingStream(document)
    if usage is None:
        usage = Usage()
    # Pin the encoding path to BOM + meta prescan + default so the stage
    # boundaries are deterministic regardless of the optional chardet install.
    kwargs = dict(usage=usage, chunk_size=chunk_size, useChardet=False)
    if budget is not None:
        kwargs["budget"] = budget

    run = {
        "label": label,
        "mode": "fragment" if fragment else "full-page",
        "budget": budget.as_dict() if isinstance(budget, Budget) else budget,
        "usage": None,
        "inner_stream": None,
        "outcome": "ok",
        "violation": None,
        "serialized_contains_marker": None,
        "python": sys.version.split()[0],
    }

    try:
        if fragment:
            tree = worker.parseFragment(source, **kwargs)
        else:
            tree = worker.parse(source, **kwargs)
        serialized = html5lib.serialize(tree, encoding="utf-8").decode("utf-8")
        run["serialized_len"] = len(serialized)
        run["serialized_markers"] = [
            marker for marker in (PLAIN_MARKER, REUSE_FULL_MARKER,
                                  REUSE_FRAGMENT_MARKER) if marker in serialized
        ]
    except BudgetExceeded as exc:
        run["outcome"] = "budget_exceeded"
        run["violation"] = exc.as_record()
        run["error"] = str(exc)

    # Snapshot the innermost countable stream only after the request finished
    # (or aborted): its counters cover every physical read of this request.
    run["inner_stream"] = {
        "read_calls": source.read_calls,
        "counted_bytes": source.counted_bytes,
    }
    run["usage"] = usage.as_dict()
    run["_usage_obj"] = usage
    run["_source_obj"] = source
    return run


def print_run_table(report, title, runs):
    print("\n== %s ==" % title)
    header = ("run", "outcome", "stage", "limit", "used",
              "inner_bytes", "read_bytes", "cached", "processed", "passes")
    print("  " + " | ".join("%-22s" % h for h in header))
    for run in runs:
        usage = run["usage"]
        violation = run["violation"] or {}
        row = [
            run["label"][:22],
            run["outcome"],
            violation.get("stage", "-"),
            str(violation.get("limit", "-")),
            str(violation.get("used", "-")),
            str(run["inner_stream"]["counted_bytes"]),
            str(usage["read_bytes"]),
            str(usage["cached_read_bytes"]),
            str(usage["processed_chars"]),
            str(usage["parse_passes"]),
        ]
        print("  " + " | ".join("%-22s" % cell for cell in row))


# ---------------------------------------------------------------------------
# Drill phases
# ---------------------------------------------------------------------------
def phase_baseline(worker, plain, reread, report):
    print("\n== Phase 1: fixed-size baseline (two equal-length inputs) ==")
    print("  DOC_SIZE=%d bytes, chunk_size=%d, meta at offset %d (prescan window %d)"
          % (DOC_SIZE, CHUNK_SIZE,
             reread.index(META_TAG.encode("ascii")), PRESCAN_WINDOW))

    plain_run = run_parse(worker, plain, budget=Budget(), label="plain-once")
    reread_run = run_parse(worker, reread, budget=Budget(), label="reread-reparse")
    report.record_run("plain-baseline", **{k: v for k, v in plain_run.items()
                                           if not k.startswith("_")})
    report.record_run("reread-baseline", **{k: v for k, v in reread_run.items()
                                            if not k.startswith("_")})
    print_run_table(report, "measured resource usage", [plain_run, reread_run])

    pu = plain_run["usage"]
    ru = reread_run["usage"]
    meta_end = reread.index(META_TAG.encode("ascii")) + len(META_TAG.encode("ascii"))

    report.check("plain parse succeeds", plain_run["outcome"] == "ok",
                 plain_run.get("error", ""))
    report.check("reread parse succeeds after encoding restart",
                 reread_run["outcome"] == "ok", reread_run.get("error", ""))
    report.check("both documents are exactly %d bytes" % DOC_SIZE,
                 len(plain) == len(reread) == DOC_SIZE)
    report.check("plain output contains all 60 rows",
                 PLAIN_MARKER in plain_run["serialized_markers"],
                 "markers=%s" % plain_run["serialized_markers"])
    report.check("reread output contains all 60 rows",
                 REREAD_MARKER in reread_run["serialized_markers"],
                 "markers=%s" % reread_run["serialized_markers"])

    # Byte-read cross-check: innermost countable stream and the meter must
    # agree on physical bytes, and both must equal the fixed document size:
    # encoding-probe rewinds are served from cache and never re-read physically.
    report.check("plain: inner stream physical bytes == DOC_SIZE",
                 plain_run["inner_stream"]["counted_bytes"] == DOC_SIZE,
                 str(plain_run["inner_stream"]["counted_bytes"]))
    report.check("reread: inner stream physical bytes == DOC_SIZE",
                 reread_run["inner_stream"]["counted_bytes"] == DOC_SIZE,
                 str(reread_run["inner_stream"]["counted_bytes"]))
    report.check("plain: meter read_bytes == inner counted bytes",
                 pu["read_bytes"] == plain_run["inner_stream"]["counted_bytes"],
                 "meter=%s inner=%s" % (pu["read_bytes"],
                                        plain_run["inner_stream"]["counted_bytes"]))
    report.check("reread: meter read_bytes == inner counted bytes",
                 ru["read_bytes"] == reread_run["inner_stream"]["counted_bytes"],
                 "meter=%s inner=%s" % (ru["read_bytes"],
                                        reread_run["inner_stream"]["counted_bytes"]))
    report.check("probe/cache re-reads observed (cached_read_bytes > 0)",
                 pu["cached_read_bytes"] > 0 and ru["cached_read_bytes"] > 0,
                 "plain cached=%d reread cached=%d"
                 % (pu["cached_read_bytes"], ru["cached_read_bytes"]))

    # Processing contrast for equal source size:
    report.check("plain tokenizer processes exactly DOC_SIZE chars in one pass",
                 pu["processed_chars"] == DOC_SIZE and pu["parse_passes"] == 1,
                 "processed=%s passes=%s" % (pu["processed_chars"],
                                             pu["parse_passes"]))
    expected_reread_processed = meta_end + DOC_SIZE
    report.check(
        "reread processes meta_end(%d) + DOC_SIZE(%d) = %d chars in two passes"
        % (meta_end, DOC_SIZE, expected_reread_processed),
        ru["processed_chars"] == expected_reread_processed
        and ru["parse_passes"] == 2,
        "processed=%s passes=%s" % (ru["processed_chars"], ru["parse_passes"]),
    )
    report.check("equal source size but reread consumes strictly more processing",
                 ru["processed_chars"] > pu["processed_chars"],
                 "%d > %d" % (ru["processed_chars"], pu["processed_chars"]))

    # Metrics must be JSON-collectible for ops pipelines.
    json.dumps({"plain": pu, "reread": ru}, ensure_ascii=False)
    report.check("usage snapshots are JSON serializable", True)

    # Same two documents with a different block size: the metered totals are
    # chunk-size independent (only the number of physical read segments moves),
    # which is what lets ops size quotas from workload rather than IO framing.
    for alt_chunk in (16, 256):
        alt_plain = run_parse(worker, plain, budget=Budget(),
                              chunk_size=alt_chunk,
                              label="plain-chunk%d" % alt_chunk)
        alt_reread = run_parse(worker, reread, budget=Budget(),
                               chunk_size=alt_chunk,
                               label="reread-chunk%d" % alt_chunk)
        report.record_run(alt_plain["label"], **{k: v for k, v in
                                                 alt_plain.items()
                                                 if not k.startswith("_")})
        report.record_run(alt_reread["label"], **{k: v for k, v in
                                                   alt_reread.items()
                                                   if not k.startswith("_")})
        apu, aru = alt_plain["usage"], alt_reread["usage"]
        report.check(
            "chunk_size=%d: plain totals unchanged (read=%d processed=%d)"
            % (alt_chunk, DOC_SIZE, DOC_SIZE),
            alt_plain["outcome"] == "ok"
            and apu["read_bytes"] == DOC_SIZE
            and apu["processed_chars"] == DOC_SIZE
            and alt_plain["inner_stream"]["counted_bytes"] == DOC_SIZE,
            "read=%s processed=%s inner=%s calls=%s"
            % (apu["read_bytes"], apu["processed_chars"],
               alt_plain["inner_stream"]["counted_bytes"],
               alt_plain["inner_stream"]["read_calls"]),
        )
        report.check(
            "chunk_size=%d: reread totals unchanged (read=%d processed=%d passes=2)"
            % (alt_chunk, DOC_SIZE, expected_reread_processed),
            alt_reread["outcome"] == "ok"
            and aru["read_bytes"] == DOC_SIZE
            and aru["processed_chars"] == expected_reread_processed
            and aru["parse_passes"] == 2
            and alt_reread["inner_stream"]["counted_bytes"] == DOC_SIZE,
            "read=%s processed=%s passes=%s"
            % (aru["read_bytes"], aru["processed_chars"], aru["parse_passes"]),
        )
        if alt_chunk < CHUNK_SIZE:
            report.check(
                "smaller blocks produce more physical read segments",
                alt_plain["inner_stream"]["read_calls"]
                > plain_run["inner_stream"]["read_calls"],
                "chunk=%d calls=%d vs chunk=%d calls=%d"
                % (alt_chunk, alt_plain["inner_stream"]["read_calls"],
                   CHUNK_SIZE, plain_run["inner_stream"]["read_calls"]),
            )

    return {
        "plain": plain_run,
        "reread": reread_run,
        "meta_end": meta_end,
        "plain_processed": pu["processed_chars"],
        "reread_processed": ru["processed_chars"],
    }


def phase_read_budget(worker, plain, baseline, report):
    print("\n== Phase 2: lower the READ budget step by step (plain input) ==")
    # (limit, expected outcome, expected stage, expected used-or-None)
    ladder = [
        (DOC_SIZE, "ok", None, None),
        (DOC_SIZE - 1, "budget_exceeded", STAGE_SOURCE_READ, DOC_SIZE),
        (DOC_SIZE // 2, "budget_exceeded", STAGE_SOURCE_READ, None),
        (PRESCAN_WINDOW, "budget_exceeded", STAGE_SOURCE_READ, None),
        (PRESCAN_WINDOW - 1, "budget_exceeded", STAGE_ENCODING_PROBE,
         PRESCAN_WINDOW),
        (64, "budget_exceeded", STAGE_ENCODING_PROBE, PRESCAN_WINDOW),
        (4, "budget_exceeded", STAGE_ENCODING_PROBE, PRESCAN_WINDOW),
        (3, "budget_exceeded", STAGE_ENCODING_PROBE, 4),
        (0, "budget_exceeded", STAGE_ENCODING_PROBE, 4),
    ]
    runs = []
    for limit, expected_outcome, expected_stage, expected_used in ladder:
        run = run_parse(worker, plain, budget=Budget(max_read_bytes=limit),
                        label="read-limit-%d" % limit)
        runs.append(run)
        report.record_run(run["label"], **{k: v for k, v in run.items()
                                           if not k.startswith("_")})
        violation = run["violation"] or {}
        name = "read budget limit=%s" % limit
        ok = run["outcome"] == expected_outcome
        detail = "outcome=%s" % run["outcome"]
        if expected_outcome == "budget_exceeded":
            ok = ok and violation.get("metric") == "read_bytes"
            ok = ok and violation.get("stage") == expected_stage
            ok = ok and violation.get("limit") == limit
            ok = ok and violation.get("used") == run["usage"]["read_bytes"]
            detail += " stage=%s used=%s" % (violation.get("stage"),
                                             violation.get("used"))
            if expected_used is not None:
                ok = ok and violation.get("used") == expected_used
                detail += " expected_used=%s" % expected_used
            report.check(name + " stops at %s" % expected_stage, ok, detail)
        else:
            report.check(name + " allows the full request", ok, detail)

    print_run_table(report, "read-budget ladder", runs)
    return runs


def phase_process_budget(worker, plain, reread, baseline, report):
    print("\n== Phase 3: lower the PROCESS budget step by step (reread input) ==")
    p_plain = baseline["plain_processed"]
    p_reread = baseline["reread_processed"]
    meta_end = baseline["meta_end"]

    ladder = [
        (p_reread, "ok", None, None),
        (p_reread - 1, "budget_exceeded", STAGE_TOKENIZE, p_reread),
        (p_plain + 500, "budget_exceeded", STAGE_TOKENIZE, None),
        (p_plain, "budget_exceeded", STAGE_TOKENIZE, None),
        (meta_end, "budget_exceeded", STAGE_TOKENIZE, None),
        (100, "budget_exceeded", STAGE_TOKENIZE, None),
        (1, "budget_exceeded", STAGE_TOKENIZE, None),
    ]
    runs = []
    for limit, expected_outcome, expected_stage, expected_used in ladder:
        run = run_parse(worker, reread,
                        budget=Budget(max_processed_chars=limit),
                        label="process-limit-%d" % limit)
        runs.append(run)
        report.record_run(run["label"], **{k: v for k, v in run.items()
                                           if not k.startswith("_")})
        violation = run["violation"] or {}
        name = "process budget limit=%s" % limit
        ok = run["outcome"] == expected_outcome
        detail = "outcome=%s" % run["outcome"]
        if expected_outcome == "budget_exceeded":
            ok = ok and violation.get("metric") == "processed_chars"
            ok = ok and violation.get("stage") == expected_stage
            ok = ok and violation.get("limit") == limit
            ok = ok and violation.get("used") == run["usage"]["processed_chars"]
            detail += " stage=%s used=%s passes=%s" % (
                violation.get("stage"), violation.get("used"),
                run["usage"]["parse_passes"])
            if expected_used is not None:
                ok = ok and violation.get("used") == expected_used
                detail += " expected_used=%s" % expected_used
            report.check(name + " stops at tokenize", ok, detail)
        else:
            report.check(name + " allows the full reread", ok, detail)

    print_run_table(report, "process-budget ladder", runs)

    # The decisive cross-document contrast: one budget between the two measured
    # processing totals lets the plain request finish but kills the reread.
    shared_limit = p_plain + 500
    plain_contrast = run_parse(
        worker, plain, budget=Budget(max_processed_chars=shared_limit),
        label="contrast-plain-p%d" % shared_limit)
    reread_contrast = run_parse(
        worker, reread, budget=Budget(max_processed_chars=shared_limit),
        label="contrast-reread-p%d" % shared_limit)
    report.record_run(plain_contrast["label"], **{k: v for k, v in
                                                 plain_contrast.items()
                                                 if not k.startswith("_")})
    report.record_run(reread_contrast["label"], **{k: v for k, v in
                                                   reread_contrast.items()
                                                   if not k.startswith("_")})
    report.check(
        "shared process quota %d: plain succeeds (processed=%d)"
        % (shared_limit, p_plain),
        plain_contrast["outcome"] == "ok"
        and plain_contrast["usage"]["processed_chars"] == p_plain,
        plain_contrast.get("error", ""),
    )
    report.check(
        "shared process quota %d: encoding-reread trips at tokenize"
        % shared_limit,
        reread_contrast["outcome"] == "budget_exceeded"
        and reread_contrast["violation"]["stage"] == STAGE_TOKENIZE,
        json.dumps(reread_contrast["violation"]),
    )
    return runs


def phase_worker_reuse(worker, report):
    print("\n== Phase 4: reuse the same worker after limit failures ==")

    # Two failed requests of each kind on the very same worker instance.
    failed_read = run_parse(worker, build_document(False),
                            budget=Budget(max_read_bytes=10),
                            label="reuse-fail-read")
    failed_process = run_parse(worker, build_document(True),
                               budget=Budget(max_processed_chars=1),
                               label="reuse-fail-process")
    report.record_run("reuse-fail-read", **{k: v for k, v in failed_read.items()
                                           if not k.startswith("_")})
    report.record_run("reuse-fail-process", **{k: v for k, v in
                                              failed_process.items()
                                              if not k.startswith("_")})
    report.check("pre-reuse read failure recorded at encoding_probe",
                 failed_read["violation"] is not None
                 and failed_read["violation"]["stage"] == STAGE_ENCODING_PROBE,
                 json.dumps(failed_read["violation"]))
    report.check("pre-reuse process failure recorded at tokenize",
                 failed_process["violation"] is not None
                 and failed_process["violation"]["stage"] == STAGE_TOKENIZE,
                 json.dumps(failed_process["violation"]))

    # Next request on the reused worker: a normal full page with its own fresh
    # budget and usage (no budget restrictions here).
    next_full = (
        b"<!DOCTYPE html><html><head><title>worker reuse</title></head>"
        b"<body><p>" + REUSE_FULL_MARKER.encode("ascii") + b"</p></body></html>"
    )
    full_run = run_parse(worker, next_full, budget=Budget(),
                        label="reuse-next-full")
    report.record_run("reuse-next-full", **{k: v for k, v in full_run.items()
                                            if not k.startswith("_")})
    fu = full_run["usage"]
    full_usage_obj = full_run["_usage_obj"]
    report.check("reused worker returns correct full-page output",
                 full_run["outcome"] == "ok"
                 and REUSE_FULL_MARKER in full_run["serialized_markers"],
                 "markers=%s" % full_run["serialized_markers"])
    report.check("next full-page request has independent zero-start usage",
                 fu["violation"] is None
                 and fu["read_bytes"] == len(next_full)
                 and fu["processed_chars"] == len(next_full)
                 and fu["parse_passes"] == 1,
                 json.dumps(fu))
    report.check("worker.last_usage points at the new request usage",
                 worker.last_usage is full_usage_obj)

    # Same metering rules for a fragment on the same worker.
    next_fragment = ("<p>" + REUSE_FRAGMENT_MARKER + "</p>").encode("ascii")
    frag_run = run_parse(worker, next_fragment,
                         budget=Budget(max_read_bytes=100000,
                                       max_processed_chars=100000),
                         fragment=True, label="reuse-next-fragment")
    report.record_run("reuse-next-fragment", **{k: v for k, v in
                                                frag_run.items()
                                                if not k.startswith("_")})
    fru = frag_run["usage"]
    frag_usage_obj = frag_run["_usage_obj"]
    report.check("reused worker returns correct fragment output",
                 frag_run["outcome"] == "ok"
                 and REUSE_FRAGMENT_MARKER in frag_run["serialized_markers"],
                 "markers=%s" % frag_run["serialized_markers"])
    report.check("fragment uses the same two-meter rules with independent usage",
                 fru["violation"] is None
                 and fru["read_bytes"] == len(next_fragment)
                 and fru["processed_chars"] == len(next_fragment)
                 and fru["parse_passes"] == 1,
                 json.dumps(fru))
    report.check("fragment usage is a fresh independent collector on the worker",
                 worker.last_usage is frag_usage_obj
                 and full_usage_obj is not frag_usage_obj)

    # The failed requests' records must survive untouched on their own usage
    # objects even though the worker moved on.
    report.check("failed request records keep their used/stage values",
                 failed_read["_usage_obj"].violation["used"]
                 == failed_read["violation"]["used"]
                 and failed_process["_usage_obj"].violation["stage"]
                 == STAGE_TOKENIZE
                 and failed_read["_usage_obj"] is not full_usage_obj
                 and failed_process["_usage_obj"] is not frag_usage_obj)

    print_run_table(report, "worker reuse",
                    [failed_read, failed_process, full_run, frag_run])

    # Ops-facing quota hint derived from the measured fixed workload.
    print("\n== Ops quota reference for this fixed workload ==")
    print("  plain request:      read_bytes=%d  processed_chars=%d"
          % (report.runs[0]["usage"]["read_bytes"],
             report.runs[0]["usage"]["processed_chars"]))
    print("  encoding-reread:    read_bytes=%d  processed_chars=%d  passes=2"
          % (report.runs[1]["usage"]["read_bytes"],
             report.runs[1]["usage"]["processed_chars"]))
    print("  Suggested per-request quotas with headroom: "
          "Budget(max_read_bytes=<source byte ceiling>, "
          "max_processed_chars=<measured tokenizer work * factor>)")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", dest="report_path",
                        help="optional path to write the JSON drill report")
    args = parser.parse_args(argv)

    print("html5lib capacity drill  (python %s, html5lib %s)"
          % (sys.version.split()[0], html5lib.__version__))
    print("Metering API: html5lib.limits.Budget / Usage / BudgetExceeded")

    plain = build_document(with_meta=False)
    reread = build_document(with_meta=True)
    worker = html5lib.HTMLParser()  # one shared worker for the whole drill
    report = DrillReport()

    baseline = phase_baseline(worker, plain, reread, report)
    phase_read_budget(worker, plain, baseline, report)
    phase_process_budget(worker, plain, reread, baseline, report)
    phase_worker_reuse(worker, report)

    if args.report_path:
        with open(args.report_path, "w", encoding="utf-8") as handle:
            json.dump({"doc_size": DOC_SIZE, "chunk_size": CHUNK_SIZE,
                       "passed": report.passed,
                       "checks": report.checks, "runs": report.runs},
                      handle, ensure_ascii=False, indent=2, default=str)
        print("\nJSON report written to %s" % args.report_path)

    total = len(report.checks)
    failed = sum(1 for item in report.checks if not item["ok"])
    print("\n== DRILL RESULT: %s (%d checks, %d failed) =="
          % ("PASSED" if report.passed else "FAILED", total, failed))
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
