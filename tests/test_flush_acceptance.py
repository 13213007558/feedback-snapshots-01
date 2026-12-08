"""Regression coverage for the SS-261208-B19 flush-vs-frame-end contract.

The full two-process, two-backend acceptance lives in
``verify/zstd_flush_acceptance.py`` (entry point ``verify/run.sh``).  These
tests pin the wire semantics directly against the active backend and run the
harness subprocesses so the reproducible acceptance is itself exercised by
pytest.  The in-process tests are backend agnostic: run the module once with
the default ``cext`` policy and once with
``PYTHON_ZSTANDARD_IMPORT_POLICY=cffi``.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import zstandard as z

REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_DIR = REPO_ROOT / "verify"
HARNESS = VERIFY_DIR / "zstd_flush_acceptance.py"

sys.path.insert(0, str(VERIFY_DIR))
import zstd_flush_acceptance as acceptance  # noqa: E402


REQUIRED_SCENARIOS = (
    "multi_flush",       # 多次中途刷新
    "normal_close",      # 正常关闭
    "write_after_flush", # 刷新后继续写入
    "lost_tail",         # 丢失最后一段（进程消失）
    "empty_close",       # 空输入完整空帧
    "empty_flush_abort", # 空输入仅刷新后消失（零字节）
)


def test_required_scenarios_and_entry_point_exist() -> None:
    for name in REQUIRED_SCENARIOS:
        assert name in acceptance.SCENARIOS
    assert HARNESS.is_file()
    assert (VERIFY_DIR / "run.sh").is_file()
    assert (VERIFY_DIR / "corpus" / "phrases.txt").is_file()


@pytest.mark.parametrize("scenario", ["multi_flush", "write_after_flush", "normal_close"])
def test_flush_boundaries_are_incrementally_readable_and_only_end_signs(
    scenario: str,
) -> None:
    wire, events, plaintext = acceptance.build_capture_in_process(scenario, z)
    info = acceptance.parse_zstd_wire(wire)
    assert info["magic_ok"] is True
    assert info["content_checksum"] is True

    client = acceptance.IncrementalClient(z, chunk_size=1)
    previous_offset = 0
    plaintext_written = 0
    for index, step in enumerate(acceptance.SCENARIOS[scenario]["steps"]):
        event = events[index]
        chunk = wire[previous_offset:event["wire_offset"]]
        previous_offset = event["wire_offset"]
        client.feed(chunk, seq=index)
        if step["op"] == "write":
            plaintext_written += len(acceptance.make_segment(step["seg"]))
        if step["op"] == "flush_block":
            obs = client.observations[-1]
            assert obs["error_type"] is None
            assert obs["eof"] is False
            assert obs["output_bytes"] == plaintext_written
            assert client.verdict() == acceptance.VERDICT_INCOMPLETE
            # The flush offset must coincide with a parsed block boundary.
            assert event["wire_offset"] in info["block_ends"]
        elif step["op"] == "frame_end":
            obs = client.observations[-1]
            assert obs["eof"] is True
            assert client.verdict() == acceptance.VERDICT_SIGNED
            assert client.output_bytes == len(plaintext)
            assert client.sha.hexdigest() == hashlib.sha256(plaintext).hexdigest()


def test_block_flush_does_not_finish_frame_and_writes_continue() -> None:
    cctx = z.ZstdCompressor(level=3, write_checksum=True)
    cobj = cctx.compressobj()
    first = "刷新后继续写入的第一段短语。" * 20
    second = "块边界之后的第二段短语，必须仍在同一帧内。" * 20
    wire = cobj.compress(first.encode())
    wire += cobj.flush(z.COMPRESSOBJ_FLUSH_BLOCK)
    # The compressor object remains usable after a block flush.
    wire += cobj.compress(second.encode())
    wire += cobj.flush(z.COMPRESSOBJ_FLUSH_FINISH)

    result = acceptance.decode_bytes(wire, chunk_size=1, zmodule=z)
    assert result["verdict"] == acceptance.VERDICT_SIGNED
    assert result["out_sha256"] == hashlib.sha256(
        first.encode() + second.encode()
    ).hexdigest()


def test_truncated_tail_at_block_boundary_is_not_signed_off() -> None:
    wire, events, plaintext = acceptance.build_capture_in_process("multi_flush", z)
    last_flush_offset = [
        e["wire_offset"] for e in events if e["op"] == "flush_block"
    ][-1]
    prefix = wire[:last_flush_offset]

    # Fine-grained feeds and large feeds must agree.
    for chunk_size in (1, 7, 4096):
        result = acceptance.decode_bytes(prefix, chunk_size=chunk_size, zmodule=z)
        assert result["verdict"] == acceptance.VERDICT_INCOMPLETE
        assert result["eof"] is False
        # All flushed plaintext is present even though the object is open.
        assert result["output_bytes"] == len(plaintext)

    full = acceptance.decode_bytes(wire, chunk_size=1, zmodule=z)
    assert full["verdict"] == acceptance.VERDICT_SIGNED
    assert full["out_sha256"] == hashlib.sha256(plaintext).hexdigest()


@pytest.mark.parametrize("cut", [1, 2, 3, 4, 5, 6, 7])
def test_tail_byte_cuts_never_sign_off(cut: int) -> None:
    wire, _, _ = acceptance.build_capture_in_process("multi_flush", z)
    result = acceptance.decode_bytes(wire[: len(wire) - cut], chunk_size=4096, zmodule=z)
    assert result["verdict"] != acceptance.VERDICT_SIGNED


def test_empty_valid_frame_differs_from_zero_bytes_and_truncated_empty() -> None:
    empty_frame = z.ZstdCompressor(write_checksum=True).compress(b"")
    assert empty_frame[:4] == acceptance.ZSTD_MAGIC

    valid = acceptance.decode_bytes(empty_frame, chunk_size=1, zmodule=z)
    assert valid["verdict"] == acceptance.VERDICT_SIGNED
    assert valid["output_bytes"] == 0
    assert valid["out_sha256"] == hashlib.sha256(b"").hexdigest()

    zero_stream = acceptance.decode_bytes(b"", chunk_size=4096, zmodule=z)
    assert zero_stream["verdict"] == acceptance.VERDICT_INCOMPLETE
    assert zero_stream["eof"] is False

    truncated_empty = acceptance.decode_bytes(empty_frame[:-1], chunk_size=1, zmodule=z)
    assert truncated_empty["verdict"] == acceptance.VERDICT_INCOMPLETE
    assert truncated_empty["eof"] is False


@pytest.mark.parametrize("mutate", ["payload", "checksum", "garbage"])
def test_corrupt_and_garbage_streams_are_rejected(mutate: str) -> None:
    wire, _, _ = acceptance.build_capture_in_process("multi_flush", z)
    if mutate == "payload":
        bad = bytearray(wire)
        bad[12] ^= 0xFF
        data = bytes(bad)
    elif mutate == "checksum":
        bad = bytearray(wire)
        bad[-1] ^= 0xFF
        data = bytes(bad)
    else:
        data = b"not a zstd frame" * 8
    result = acceptance.decode_bytes(data, chunk_size=4096, zmodule=z)
    assert result["verdict"] == acceptance.VERDICT_ERROR
    assert result["error_type"] == "ZstdError"


def test_active_backend_matches_import_policy() -> None:
    policy = os.environ.get("PYTHON_ZSTANDARD_IMPORT_POLICY", "default")
    if policy in ("cext", "cffi"):
        assert z.backend == policy
    assert z.ZSTD_VERSION == (1, 6, 0)


def test_harness_smoke_subprocess_passes_all_gates(tmp_path: Path) -> None:
    workdir = tmp_path / "work"
    report_path = tmp_path / "acceptance-report.json"
    markdown_path = tmp_path / "ACCEPTANCE_REPORT.md"
    env = os.environ.copy()
    proc = subprocess.run(
        [
            sys.executable, str(HARNESS), "smoke",
            "--workdir", str(workdir),
            "--report", str(report_path),
            "--markdown", str(markdown_path),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["summary"]["all_pass"] is True
    assert report["summary"]["failed_checks"] == 0
    assert report["gates"]["functional_two_process"]["pass"] is True
    assert report["gates"]["adversarial_rejection"]["pass"] is True
    assert report["gates"]["backend_parity"]["pass"] is True
    assert report["gates"]["phrase_corpus_10s"]["pass"] is True

    comparison = report["backend_comparison"]
    for row in comparison["scenarios"]:
        assert row["wire_bytes"]["cext"] == row["wire_bytes"]["cffi"]
        assert row["wire_sha256"]["cext"] == row["wire_sha256"]["cffi"]
        assert row["match"] is True
    assert markdown_path.read_text(encoding="utf-8").startswith("# zstd")


def test_rss_gate_subprocess_under_12_mib_extra(tmp_path: Path) -> None:
    report_path = tmp_path / "rss-report.json"
    proc = subprocess.run(
        [
            sys.executable, str(HARNESS), "rss-check",
            "--workdir", str(tmp_path / "rss-work"),
            "--report", str(report_path),
        ],
        cwd=str(REPO_ROOT),
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    gate = json.loads(report_path.read_text(encoding="utf-8"))["gate"]
    assert gate["pass"] is True
    limit = acceptance.RSS_EXTRA_LIMIT_BYTES
    for backend, info in gate["backends"].items():
        assert info["extra_consumer_rss_bytes"] < limit, (
            backend, info["extra_consumer_rss_mib"]
        )
        assert info["sha256_match"] is True
        assert info["bytes_ok"] is True
