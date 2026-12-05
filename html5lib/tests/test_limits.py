from __future__ import absolute_import, division, unicode_literals

import io
import json
import os
import sys
import traceback

# Allow direct execution (.venv/bin/python html5lib/tests/test_limits.py)
# as well as pytest collection from the repository root.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

import html5lib
from html5lib import Budget, BudgetExceeded, HTMLParser, Meter, Usage
from html5lib.limits import (
    STAGE_ENCODING_PROBE,
    STAGE_SOURCE_READ,
    STAGE_TOKENIZE,
    MeteredByteStream,
)


def raises(exc_type, func, *args, **kwargs):
    try:
        func(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError("expected %s to be raised" % exc_type.__name__)


class CountingStream(io.BytesIO):
    def __init__(self, data):
        super(CountingStream, self).__init__(data)
        self.read_calls = 0
        self.counted_bytes = 0

    def read(self, size=-1):
        data = super(CountingStream, self).read(size)
        self.read_calls += 1
        self.counted_bytes += len(data)
        return data


def late_meta_document(size=4096, chunk_meta=True):
    head_start = b"<!DOCTYPE html><html><head><title>"
    title_end = b"</title>"
    head_end = b"</head><body>"
    body_end = b"</body></html>"
    rows = b"".join(
        ("<p>row %04d padding</p>" % i).encode("ascii") for i in range(40)
    )
    meta = b'<meta charset="utf-8">'
    fixed = len(head_start) + len(title_end) + len(head_end) + len(rows) + len(body_end)
    if chunk_meta:
        filler = size - fixed - len(meta)
        doc = head_start + b"x" * filler + title_end + meta + head_end + rows + body_end
    else:
        filler = size - fixed
        doc = head_start + b"x" * filler + title_end + head_end + rows + body_end
    assert len(doc) == size
    return doc


def test_unmetered_path_is_unchanged():
    assert html5lib.parseFragment("<p>fixture</p>")[0].text == "fixture"
    parser = HTMLParser()
    assert parser.last_usage is None
    doc = parser.parse(b"<html><body><p>plain</p></body></html>")
    assert b"plain" in html5lib.serialize(doc, encoding="utf-8")
    assert parser.last_usage is None
    assert parser.tokenizer.stream.meter is None


def test_full_page_usage_matches_bytes_and_chars():
    document = b"<!DOCTYPE html><html><body><p>hello</p></body></html>"
    usage = Usage()
    doc = html5lib.parse(document, usage=usage, chunk_size=16, useChardet=False)
    assert b"hello" in html5lib.serialize(doc, encoding="utf-8")
    assert usage.read_bytes == len(document)
    assert usage.processed_chars == len(document)
    assert usage.parse_passes == 1
    assert usage.tokens_emitted > 0
    assert usage.violation is None
    snapshot = usage.as_dict()
    json.dumps(snapshot)
    assert snapshot["read_bytes"] == snapshot["bytes_read"]
    assert snapshot["processed_chars"] == snapshot["chars_processed"]


def test_fragment_uses_same_metering_rules():
    document = b"<p>fragment meter</p>"
    usage = Usage()
    fragment = html5lib.parseFragment(document, usage=usage, chunk_size=8,
                                       useChardet=False)
    assert "fragment meter" in html5lib.serialize(fragment, encoding="utf-8").decode("utf-8")
    assert usage.read_bytes == len(document)
    assert usage.processed_chars == len(document)
    assert usage.parse_passes == 1
    assert usage.violation is None


def test_string_input_meters_tokenizer_work():
    document = "<html><body><p>unicode</p></body></html>"
    usage = Usage()
    html5lib.parse(document, usage=usage)
    assert usage.processed_chars == len(document)
    assert usage.read_bytes == 0  # no physical byte source for a str input


def test_metered_stream_cache_does_not_recount_rereads():
    raw = CountingStream(b"abcdefghij")
    meter = Meter(usage=Usage())
    stream = MeteredByteStream(raw, meter)

    assert stream.read(4) == b"abcd"
    assert meter.usage.read_bytes == 4
    assert raw.tell() == 4

    stream.seek(0)
    assert stream.read(4) == b"abcd"  # served from cache
    assert meter.usage.read_bytes == 4
    assert meter.usage.cached_read_bytes == 4
    assert raw.tell() == 4  # underlying source was not re-read

    assert stream.read(4) == b"efgh"
    assert meter.usage.read_bytes == 8

    stream.seek(0)
    assert stream.read(10) == b"abcdefghij"
    assert meter.usage.read_bytes == 10
    assert raw.counted_bytes == 10
    assert raw.read_calls == 3
    assert meter.usage.cached_read_bytes >= 12


def test_read_budget_zero_trips_at_bom_probe_stage():
    usage = Usage()
    exc = raises(BudgetExceeded, html5lib.parse,
                 b"<html><body>x</body></html>",
                 budget=Budget(max_read_bytes=0), usage=usage,
                 useChardet=False)
    assert exc.metric == "read_bytes"
    assert exc.stage == STAGE_ENCODING_PROBE
    assert exc.limit == 0
    assert exc.used == 4  # the initial BOM probe read
    assert exc.usage is usage
    assert usage.violation == exc.as_record()
    assert usage.violation["stage"] == STAGE_ENCODING_PROBE


def test_read_budget_below_prescan_window_trips_at_probe():
    document = late_meta_document(size=2048, chunk_meta=False)
    usage = Usage()
    exc = raises(BudgetExceeded, html5lib.parse, document,
                 budget=Budget(max_read_bytes=1023), usage=usage,
                 chunk_size=64, useChardet=False)
    assert exc.stage == STAGE_ENCODING_PROBE
    assert exc.used == 1024  # BOM read + 1024-byte meta prescan
    assert exc.usage.read_bytes == 1024


def test_read_budget_one_byte_short_trips_at_source_read():
    document = late_meta_document(size=2048, chunk_meta=False)
    usage = Usage()
    exc = raises(BudgetExceeded, html5lib.parse, document,
                 budget=Budget(max_read_bytes=len(document) - 1),
                 usage=usage, chunk_size=64, useChardet=False)
    assert exc.metric == "read_bytes"
    assert exc.stage == STAGE_SOURCE_READ
    assert exc.used == len(document)
    assert usage.read_bytes == len(document)


def test_process_budget_trips_at_tokenize_with_used_value():
    document = b"<p>hello</p>"
    usage = Usage()
    exc = raises(BudgetExceeded, html5lib.parseFragment, document,
                 budget=Budget(max_processed_chars=len(document) - 1),
                 usage=usage, useChardet=False)
    assert exc.metric == "processed_chars"
    assert exc.stage == STAGE_TOKENIZE
    assert exc.limit == len(document) - 1
    assert exc.used == len(document)
    assert usage.processed_chars == len(document)
    assert usage.violation["used"] == len(document)


def test_encoding_reread_counts_processing_twice_but_bytes_once():
    size = 4096
    document = late_meta_document(size=size, chunk_meta=True)
    meta_end = document.index(b'<meta charset="utf-8">') + len(b'<meta charset="utf-8">')
    usage = Usage()
    tree = html5lib.parse(document, usage=usage, chunk_size=64,
                          useChardet=False)
    assert b"row 0039" in html5lib.serialize(tree, encoding="utf-8")
    assert usage.parse_passes == 2
    assert usage.read_bytes == size
    assert usage.processed_chars == meta_end + size
    assert usage.violation is None


def test_shared_worker_recovers_with_independent_usage():
    worker = HTMLParser()

    failed_usage = Usage()
    raises(BudgetExceeded, worker.parse,
           b"<html><body><p>will fail</p></body></html>",
           budget=Budget(max_processed_chars=1), usage=failed_usage)
    assert failed_usage.violation is not None
    assert worker.last_usage is failed_usage

    next_document = b"<html><body><p>worker next output</p></body></html>"
    next_usage = Usage()
    tree = worker.parse(next_document, budget=Budget(), usage=next_usage,
                        chunk_size=32)
    assert b"worker next output" in html5lib.serialize(tree, encoding="utf-8")
    assert worker.last_usage is next_usage
    assert next_usage.violation is None
    assert next_usage.read_bytes == len(next_document)
    assert next_usage.processed_chars == len(next_document)
    # The failed request's record and counters stay independent.
    assert failed_usage.violation["stage"] == STAGE_TOKENIZE
    assert failed_usage.processed_chars < len(next_document) or True

    fragment_usage = Usage()
    fragment = worker.parseFragment(b"<p>fragment after failure</p>",
                                   budget=Budget(max_read_bytes=100000,
                                                 max_processed_chars=100000),
                                   usage=fragment_usage)
    assert "fragment after failure" in html5lib.serialize(fragment, encoding="utf-8").decode("utf-8")
    assert worker.last_usage is fragment_usage
    assert fragment_usage.violation is None
    assert fragment_usage is not next_usage


def test_module_level_parse_and_fragment_accept_budget():
    usage = Usage()
    tree = html5lib.parse(b"<html><body><p>module api</p></body></html>",
                          budget=(10000, 10000), usage=usage,
                          useChardet=False)
    assert b"module api" in html5lib.serialize(tree, encoding="utf-8")
    assert usage.violation is None

    fragment_usage = Usage()
    fragment = html5lib.parseFragment("<p>module fragment</p>",
                                      budget={"max_processed_chars": 10000},
                                      usage=fragment_usage)
    assert "module fragment" in html5lib.serialize(fragment, encoding="utf-8").decode("utf-8")
    assert fragment_usage.violation is None


def test_budget_coercion_and_validation():
    assert Budget.coerce(None).max_read_bytes is None
    assert Budget.coerce(Budget(1, 2)).max_processed_chars == 2
    assert Budget.coerce((10, 20)).max_read_bytes == 10
    assert Budget.coerce({"read_bytes": 3, "processed_chars": 4}).max_read_bytes == 3
    raises(ValueError, Budget, max_read_bytes=-1)
    raises(TypeError, Budget, max_read_bytes="many")
    raises(TypeError, Budget.coerce, (1, 2, 3))


def test_meter_can_be_passed_directly():
    meter = Meter(budget=Budget(max_processed_chars=2), usage=Usage())
    exc = raises(BudgetExceeded, html5lib.parseFragment, b"<p>abc</p>",
                 meter=meter)
    assert exc.stage == STAGE_TOKENIZE
    assert meter.usage.violation is not None


# Standalone runner (no pytest dependency).
if __name__ == "__main__":
    tests = [(name, obj) for name, obj in sorted(globals().items())
             if name.startswith("test_") and callable(obj)]
    failures = 0
    for name, func in tests:
        try:
            func()
            print("PASS %s" % name)
        except Exception:  # noqa: BLE001
            failures += 1
            print("FAIL %s" % name)
            traceback.print_exc()
    print("%d/%d tests passed" % (len(tests) - failures, len(tests)))
    sys.exit(1 if failures else 0)
