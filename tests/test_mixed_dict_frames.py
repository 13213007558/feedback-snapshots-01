"""Regression tests for mixed dictionary-compressed frame logs.

Covers the reconciliation contract from the B15 feedback task:

* concatenated frames using different dictionaries;
* a later frame whose dictionary is unpaired must be classified as
  ``missing_dictionary`` by every streaming and one-shot entry point;
* truncated segments must be classified as ``truncated`` regardless of read
  granularity or backend;
* healthy frames decode to byte-identical content and only complete healthy
  frames enter the verified list;
* failures do not poison a decompressor for subsequent dictionary-free
  streams;
* streaming decompression of 32 MiB legal data stays within a 16 MiB extra
  peak-RSS budget, observed in subprocesses for both the C and CFFI
  backends.

The granularity matrix itself lives in
:mod:`tests.mixed_dict_harness` so the same checks can be run as a standalone
acceptance script across both backends.
"""

import pytest

import zstandard as zstd

from . import mixed_dict_harness as harness


def test_classifier_reconciles_categories():
    assert (
        zstd.classify_decompression_error(zstd.ZstdError("decompression error: Dictionary mismatch"))
        == zstd.DECOMPRESS_MISSING_DICTIONARY
    )
    assert (
        zstd.classify_decompression_error(
            zstd.ZstdError("zstd decompress error: Dictionary mismatch")
        )
        == zstd.DECOMPRESS_MISSING_DICTIONARY
    )
    assert (
        zstd.classify_decompression_error(
            zstd.ZstdError("decompression error: did not decompress full frame")
        )
        == zstd.DECOMPRESS_TRUNCATED
    )
    assert (
        zstd.classify_decompression_error(
            zstd.ZstdError("error determining content size from frame header")
        )
        == zstd.DECOMPRESS_TRUNCATED
    )
    assert (
        zstd.classify_decompression_error(
            zstd.ZstdError("zstd decompress error: Corruption detected")
        )
        == zstd.DECOMPRESS_CORRUPT
    )


def test_matrix_reconciles_all_entries_and_granularities():
    failures = harness.matrix_failures()
    assert not failures, "mixed-frame reconciliation failures:\n" + "\n".join(failures)


def test_healthy_frames_content_complete_and_verified_list_isolated():
    fixtures = harness.build_fixtures()

    # The first (dictionary-paired) frame is fully healthy through the
    # streaming reader at every read granularity.
    for read_size in (1, 17, 4096):
        for read_chunk in (1, 17, 4096):
            category, output, detail = harness.run_reader(
                fixtures.frame_one, fixtures.ctx_one, read_size, read_chunk
            )
            assert category == zstd.DECOMPRESS_OK, detail
            assert output == fixtures.payload_one

    # The receiver-style verified list keeps exactly the complete healthy
    # frames; the missing-dictionary and truncated frames are excluded.
    failures = harness.verified_list_and_reuse_checks(fixtures)
    assert not failures, "\n".join(failures)


def test_missing_dictionary_and_truncation_match_oneshot_per_segment():
    fixtures = harness.build_fixtures()

    # Same segment bytes through the per-frame one-shot entry and the
    # streaming iterator/reader must yield the same category.
    cases = [
        (fixtures.frame_two, zstd.DECOMPRESS_MISSING_DICTIONARY),
        (fixtures.frame_one[: fixtures.cut_deep_one], zstd.DECOMPRESS_TRUNCATED),
        (fixtures.frame_one[:6], zstd.DECOMPRESS_TRUNCATED),
    ]
    for segment, expected in cases:
        oneshot_category, _, _ = harness.run_oneshot(segment, fixtures.ctx_one)
        assert oneshot_category == expected

        reader_category, _, _ = harness.run_reader(segment, fixtures.ctx_one, 7, 13)
        assert reader_category == expected

        iter_category, _, _ = harness.run_iter(segment, fixtures.ctx_one, 11, 13)
        assert iter_category == expected

        obj_category, _, _ = harness.run_decompressobj(segment, fixtures.ctx_one, 32)
        assert obj_category == expected


@pytest.mark.parametrize("policy", harness.BACKENDS)
def test_subprocess_matrix_both_backends(policy):
    # The in-process matrix runs under the active pytest policy; this test
    # explicitly re-runs the full matrix in a fresh subprocess per backend.
    report = harness._run_child(["--child-matrix"], policy)
    assert report["backend"] == policy
    assert not report["failures"], (
        f"backend {policy} matrix failures:\n" + "\n".join(report["failures"])
    )


def test_32mib_streaming_memory_budget_subprocess():
    reports = harness.measure_memory_budget()
    assert reports, "no memory reports produced"

    for report in reports:
        assert report["content_complete"], report
        assert report["drained_bytes"] == harness.BIG_DATA_SIZE, report
        assert report["within_limit"], (
            f"backend={report['backend']} rs={report['read_size']} "
            f"rc={report['read_chunk']} extra={report['extra_kib']} KiB "
            f"exceeds {report['limit_kib']} KiB budget: {report}"
        )

    # Both production backends must be covered.
    assert {report["backend"] for report in reports} == set(harness.BACKENDS)
