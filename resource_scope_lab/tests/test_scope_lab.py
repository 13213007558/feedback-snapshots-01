"""End-to-end verification of the resource-scope lab record."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

LAB_ROOT = Path(__file__).resolve().parents[1]
RUNNER = LAB_ROOT / "run_record.py"
TRANSCRIPT = LAB_ROOT / "records" / "transcript.json"
REPORT = LAB_ROOT / "records" / "REPORT.md"

SCENARIOS = [
    "overlap-failer-exits-first",
    "overlap-survivor-exits-first",
    "reentrancy-nested",
]
EXPECTED_ORDERS = {
    "overlap-failer-exits-first": ["reader-A", "reader-B"],
    "overlap-survivor-exits-first": ["reader-B", "reader-A"],
    "reentrancy-nested": ["reader-R-inner", "reader-R-outer"],
}


@pytest.fixture(scope="module")
def transcript() -> dict:
    process = subprocess.run(
        [sys.executable, str(RUNNER)],
        cwd=str(LAB_ROOT),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert process.returncode == 0, process.stdout + process.stderr
    assert TRANSCRIPT.exists()
    return json.loads(TRANSCRIPT.read_text(encoding="utf-8"))


def test_runner_reports_all_checks_passing(transcript: dict) -> None:
    assert transcript["ok"] is True
    assert transcript["summary"]["failed"] == 0
    assert transcript["summary"]["passed"] == transcript["summary"]["total"]
    assert set(transcript["backends"]) == {"directory", "zip"}
    for backend, report in transcript["backends"].items():
        assert report["ok"] is True
        assert report["checks_failed"] == 0
        assert report["checks_passed"] >= 30
    assert REPORT.exists() and "资源作用域授权实验记录" in REPORT.read_text(encoding="utf-8")


@pytest.mark.parametrize("backend", ["directory", "zip"])
def test_exit_orders_and_denied_third_call(transcript: dict, backend: str) -> None:
    report = transcript["backends"][backend]
    for scenario in SCENARIOS:
        assert report["exit_orders"][scenario] == EXPECTED_ORDERS[scenario]
    denied = [event for event in report["events"] if event["kind"] == "access_denied"]
    assert len(denied) == 3
    assert all(event["entered_scope"] is False for event in denied)
    assert all(event["new_temp_entries"] == [] for event in denied)


@pytest.mark.parametrize("backend", ["directory", "zip"])
def test_every_read_matches_original_asset(transcript: dict, backend: str) -> None:
    canonical_sha = transcript["canonical"]["sha256"]
    reads = [
        event for event in transcript["backends"][backend]["events"]
        if event["kind"] == "resource_read"
    ]
    assert len(reads) == 9
    for event in reads:
        assert event["sha256"] == canonical_sha
        assert json.loads(event["content_json"]) == transcript["canonical"]["text"]


def test_original_package_and_zip_survive(transcript: dict) -> None:
    package_asset = LAB_ROOT / "package_src" / "tiny_pkg" / "asset.txt"
    package_init = LAB_ROOT / "package_src" / "tiny_pkg" / "__init__.py"
    zip_copy = LAB_ROOT / "artifacts" / "tiny_pkg.zip"
    assert package_asset.exists() and package_init.exists() and zip_copy.exists()
    import hashlib

    assert hashlib.sha256(package_asset.read_bytes()).hexdigest() == transcript["canonical"]["sha256"]
    assert any(check["name"] == "cross.original-package-files-still-present-after-all-processing"
               and check["ok"] for check in transcript["cross_checks"])
