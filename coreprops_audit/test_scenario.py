"""Pytest entry points for the core-properties provenance scenario."""

from __future__ import annotations

import json
from pathlib import Path

from .scenario import run_scenario
from .service import FileService, package_has_core_part, sha256_of
from .verify import inspect_docx


def it_reconciles_scenario(tmp_path):
    problems = run_scenario(tmp_path / "audit")
    assert problems == []


def it_keeps_templates_untouched_and_records_status(tmp_path):
    root = tmp_path / "audit"
    problems = run_scenario(root)
    assert problems == []

    service = FileService(root / "work")
    templates = service.registry["templates"]
    deliveries = service.registry["deliveries"]

    # registered versions keep their original bytes and OPC shape
    for record in templates.values():
        path = Path(record["path"])
        assert sha256_of(path) == record["sha256"]
        assert package_has_core_part(path) == record["has_core_props_part"]

    # delivery status is independently auditable from the registry
    assert deliveries["d1"]["status"] == "delivered"
    assert deliveries["d2"]["status"] == "delivered"
    assert len(deliveries["d1"]["destinations"]) == 2

    # the failed-then-retried delivery used one registered version throughout
    assert deliveries["d1"]["version_id"] == "tpl-b@v1"
    provenance = deliveries["d1"]["provenance"]
    for dest in deliveries["d1"]["destinations"]:
        manifest = json.loads(Path(dest).with_suffix(".provenance.json").read_text())
        assert manifest == provenance


def it_distinguishes_time_sources(tmp_path):
    root = tmp_path / "audit"
    assert run_scenario(root) == []

    d1_props = inspect_docx(root / "out/d1/copy-1.docx")["props"]
    d2_props = inspect_docx(root / "out/d2/copy-1.docx")["props"]
    naive_props = inspect_docx(root / "out/naive-reference.docx")["props"]

    # no-props template: timestamps come from the injected service clock
    assert d1_props["created"] == "2026-12-02T09:00:00Z"
    assert d1_props["modified"] == "2026-12-02T09:00:00Z"
    # with-props template: created survives from 2001, modified overridden
    assert d2_props["created"] == "2001-02-03T04:05:06Z"
    assert d2_props["modified"] == "2026-12-02T11:00:00Z"
    # naive render: modified is library-constructed "now", not template time
    assert naive_props["modified"].startswith("2026-")
    assert naive_props["title"] == "Word Document"
    assert naive_props["last_modified_by"] == "python-docx"
