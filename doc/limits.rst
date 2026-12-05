Per-request budgets and usage metering
======================================

When the document-preview batch and ordinary parse traffic share one worker
pool, capacity planning needs to know how much of *each* resource a single
parse request consumes.  html5lib can meter two independent layers for every
request and enforce a configurable budget on each:

* **Source-stream reads** -- physical bytes pulled from the chunked input
  source (``Usage.read_bytes``).  Encoding detection probes the leading
  bytes (BOM, the first 1024 bytes for a ``<meta>`` prescan, optionally
  chardet) and rewinds the stream.  The rewound reads are served from a
  small cache kept by :class:`~html5lib.limits.MeteredByteStream`; they are
  reported as ``Usage.cached_read_bytes`` but never added to
  ``read_bytes`` again.
* **Tokenizer work** -- characters actually consumed by the tokenizer state
  machine (``Usage.processed_chars``).  If a late encoding declaration makes
  the parser restart the tokenizer (``_ReparseException``), the second pass
  counts again: re-parsing still occupies the processing quota even though
  the bytes come from the cache.

The same rules apply to full documents (:func:`html5lib.parse`,
:meth:`html5lib.HTMLParser.parse`) and fragments
(:func:`html5lib.parseFragment`,
:meth:`html5lib.HTMLParser.parseFragment`).  Metering is opt-in: when no
``budget``/``usage``/``meter`` is passed, html5lib runs its original,
uninstrumented path.

Quick start
-----------

.. code-block:: python

    from html5lib import parse, Budget, Usage, BudgetExceeded

    budget = Budget(max_read_bytes=64 * 1024,      # physical source bytes
                    max_processed_chars=256 * 1024)  # tokenizer characters
    usage = Usage()

    try:
        document = parse(file_object, budget=budget, usage=usage,
                         chunk_size=4096)
    except BudgetExceeded as exc:
        # exc.metric  -> "read_bytes" or "processed_chars"
        # exc.stage   -> "encoding_probe", "source_read" or "tokenize"
        # exc.used    -> counter value after the crossing increment
        # exc.limit   -> the configured quota
        record = usage.violation   # same record as exc.as_record()
        ...
    else:
        metrics = usage.as_dict()  # JSON-serializable collector snapshot
        # metrics["read_bytes"], metrics["processed_chars"],
        # metrics["cached_read_bytes"], metrics["parse_passes"], ...

``Budget`` also accepts a ``(max_read_bytes, max_processed_chars)`` pair or a
mapping, and a :class:`~html5lib.limits.Meter` can be passed directly as
``meter=`` when one object should own both budget and counters.  ``chunk_size``
overrides the stream's chunk size (default 10240) and is useful for making
small-block IO visible in a drill.

Attribution for capacity decisions
----------------------------------

A :class:`~html5lib.limits.BudgetExceeded` record names the layer that
exhausted its quota:

* ``stage="encoding_probe"`` with ``metric="read_bytes"`` -- the limit was
  crossed while the BOM/meta/chardet probe read the raw source (for very
  tight byte quotas; the fixed prescan window is 1024 bytes).
* ``stage="source_read"`` with ``metric="read_bytes"`` -- the limit was
  crossed while the parser read chunks after encoding detection.  If this
  layer trips first, the IO/source-reading path (or the source byte ceiling)
  needs capacity.
* ``stage="tokenize"`` with ``metric="processed_chars"`` -- the tokenizer
  consumed more characters than the processing quota, including any
  encoding-triggered re-parse.  If this layer trips first, the CPU/tokenizer
  layer needs capacity.

Because the two counters are independent, quotas can be set from measured
workload: size ``max_read_bytes`` from the physical source bytes a request
actually pulls (cache re-reads excluded) and ``max_processed_chars`` from the
tokenizer work, remembering that an encoding re-parse roughly doubles the
processed characters of the affected prefix plus the full document.

Worker reuse and per-request independence
-----------------------------------------

A worker is simply a reused :class:`~html5lib.HTMLParser` instance.  Each
request installs its own meter; pass a fresh :class:`Usage` (and the
request's own :class:`Budget`) on every call.  A failed request raises
:class:`~html5lib.limits.BudgetExceeded` but leaves the parser usable: the
next ``parse``/``parseFragment`` call builds a fresh tokenizer and tree state,
and ``parser.last_usage`` points at the most recent request's collector.
The failed request's ``Usage`` object keeps its ``violation`` record with the
used value and stage.

.. code-block:: python

    worker = HTMLParser()  # long-lived worker

    for request in incoming:
        usage = Usage()
        budget = Budget(max_read_bytes=request.read_quota,
                        max_processed_chars=request.process_quota)
        try:
            tree = worker.parse(request.stream, budget=budget, usage=usage)
        except BudgetExceeded:
            emit_violation(usage.violation)
            continue
        emit_metrics(usage.as_dict())

Fixed-size local capacity drill
-------------------------------

``benchmarks/capacity_drill.py`` is a self-contained, fixed-size exercise
(standard library + html5lib only; no pytest or chardet required):

.. code-block:: sh

    .venv/bin/python benchmarks/capacity_drill.py
    .venv/bin/python benchmarks/capacity_drill.py --report report.json

It builds two equal-length (4096-byte) ordinary documents and parses them
with a 64-byte chunk size on one shared worker:

* a plain document making one tokenizer pass;
* an encoding-reread document with a ``<meta charset="utf-8">`` placed beyond
  the 1024-byte prescan window, triggering an encoding change and a second
  parse pass.

An innermost ``CountingStream`` counts every physical read; the drill
cross-checks it against the meter.  It then lowers the read budget and the
process budget rung by rung, pins the exact stage and used value of each
trip, checks chunk-size independence (16/64/256-byte blocks change read-call
counts but not byte/character totals), and finally reuses the same worker
after failures for a correct full-page and fragment request with independent
usage.  The script exits non-zero if any of its checks fails.

API reference
-------------

.. automodule:: html5lib.limits
    :members:
    :show-inheritance:
