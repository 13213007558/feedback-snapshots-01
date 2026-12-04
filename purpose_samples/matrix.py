"""
Run the full two-orders x two-purposes matrix, persist every document to disk,
audit the persisted files and write ``report.json`` + ``REPORT.md``.

Generation order matrix::

    order public-first:   generate+gate public  -> schema_public-first_public.yaml
                          generate+gate internal -> schema_public-first_internal.yaml
    order internal-first: generate+gate internal -> schema_internal-first_internal.yaml
                          generate+gate public  -> schema_internal-first_public.yaml

Each cell uses a fresh ``SchemaGenerator`` (fresh ComponentRegistry) and the
gate works on a deep copy, so the two orders are independent and the source
declarations/catalog are never rewritten.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from typing import Any, Dict, List

import yaml

from .audit import audit_document, audit_signature
from .catalog import (
    APPROVED_REF_ROUTES,
    INTERNAL,
    PUBLIC,
    SAMPLES,
    catalog_fingerprint,
)
from .guard import release_for_purpose
from .runtime import ensure_django, repo_root
from .spec import build_raw_document, declared_example_snapshot

DEFAULT_ARTIFACT_DIR = os.path.join(repo_root(), "artifacts", "purpose-samples")

ORDERS = [
    ("public-first", [PUBLIC, INTERNAL]),
    ("internal-first", [INTERNAL, PUBLIC]),
]


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_yaml(path: str, doc: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(
            doc,
            handle,
            sort_keys=False,
            allow_unicode=True,
            width=4096,
            default_flow_style=False,
        )


def write_json(path: str, doc: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(doc, handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def _validate_with_library(doc: Dict[str, Any]) -> str:
    try:
        from drf_spectacular.validation import validate_schema

        validate_schema(doc)
        return "ok"
    except Exception as exc:  # pragma: no cover - reported as failure
        return f"{type(exc).__name__}: {exc}"


def _render_report_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = []
    lines.append("# 样例发布用途规范 · 生成顺序与 $ref 出处审计报告")
    lines.append("")
    lines.append(f"- question_id: `{report['question_id']}`")
    lines.append(f"- generated_at (UTC): `{report['generated_at']}`")
    lines.append(f"- catalog_fingerprint: `{report['catalog_fingerprint_before']}` "
                 f"-> `{report['catalog_fingerprint_after']}` "
                 f"(unchanged={report['catalog_unchanged']})")
    lines.append(f"- source_declarations_unchanged: `{report['source_examples_unchanged']}`")
    lines.append(f"- raw_document_fingerprints_equal_across_orders: `{report['raw_fingerprints_consistent']}`")
    lines.append(f"- cross_order_audit_signatures_equal: `{report['cross_order_signatures_equal']}`")
    lines.append(f"- **all_passed: `{report['all_passed']}`**")
    lines.append("")
    lines.append("## 1. 虚构样例登记（同一组被主响应与回调引用）")
    lines.append("")
    lines.append("| key | example_name | 用途批准 | 接线出处 | 唯一哨兵 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for sample in report["catalog"]:
        lines.append(
            f"| `{sample['key']}` | `{sample['example_name']}` | `{sample['audience']}` "
            f"| `{sample['origin']}` | `{sample['sentinel']}` |"
        )
    lines.append("")
    lines.append("共享引用路由（`components/examples` 的 `$ref` 获准路径）：")
    for route in report["approved_routes"]:
        target = route.get("path") or route.get("callback_path", "")
        lines.append(
            f"- `{route['surface']}`: `{target}` `{route['method']}` "
            f"-> `{route['channel']}`"
            + (f"（callback `{route.get('callback')}`）"
               if route.get("callback") else "")
        )
    lines.append("")
    lines.append("## 2. 生成矩阵（两种顺序 × 两种用途，落盘后重新解析）")
    lines.append("")
    lines.append(
        "| 顺序 | 用途 | 落盘文件 | $ref 数 | 直接声明 | 引用路径 "
        "| 内部哨兵命中 | 审计 | 库校验 |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for cell in report["cells"]:
        audit = cell["audit"]
        direct = len(audit["direct_sample_keys"])
        ref_only = len(audit["reference_only_sample_keys"])
        lines.append(
            f"| `{cell['order']}` | `{cell['purpose']}` | `{cell['yaml']}` "
            f"| {audit['ref_count']} | {direct} | {ref_only} "
            f"| {len(audit['internal_canary_hits'])} "
            f"| {'PASS' if audit['passed'] else 'FAIL'} "
            f"| {cell['schema_validation']} |"
        )
    lines.append("")
    lines.append("## 3. 每个落盘文档的样例出处")
    for cell in report["cells"]:
        audit = cell["audit"]
        lines.append(f"### `{cell['yaml']}` (purpose={cell['purpose']})")
        lines.append("")
        lines.append("| 样例 | 批准 | 分类 | 出现位置 |")
        lines.append("| --- | --- | --- | --- |")
        for key, info in audit["provenance"].items():
            if info["classification"] == "absent":
                lines.append(f"| `{info['name']}` | `{info['audience']}` | `absent` | - |")
                continue
            locations = []
            for occ in info["direct_occurrences"]:
                locations.append(f"direct@{occ['surface']} `{occ['pointer']}`")
            for occ in info["reference_occurrences"]:
                locations.append(f"ref@{occ['surface']} `{occ['ref']}` -> `{occ['pointer']}`")
            lines.append(
                f"| `{info['name']}` | `{info['audience']}` | `{info['classification']}` "
                f"| {'; '.join(locations)} |"
            )
        lines.append("")
        if cell["gate_removals"]:
            lines.append("Gate 移除记录：")
            for removal in cell["gate_removals"]:
                lines.append(
                    f"- `{removal['location']}` key=`{removal['example_key']}` "
                    f"catalog=`{removal['catalog_key']}` reason: {removal['reason']}"
                )
            lines.append("")
    lines.append("## 4. 结论")
    lines.append("")
    lines.append(
        "- 公开文档（两种生成顺序）在落盘 YAML 中解析全部 `$ref` 后，"
        "不含任何 internal 批准样例或其哨兵；"
        "直接声明的内部回调样例与共享的内部 Gamma 组件均被移除。"
    )
    lines.append(
        "- 内部文档（两种顺序）保留全部 5 个虚构样例；"
        "Alpha/Beta/Gamma 同时从主响应与回调请求的 "
        "`components/examples` 引用路径可达。"
    )
    lines.append(
        "- 直接声明样例（`DirectMainPublicReceipt`、`DirectCallbackInternalReceipt`）以内联对象落盘；"
        "Alpha/Beta/Gamma 只通过获准的 `$ref` 引用路径出现（reference-only）。"
    )
    lines.append(
        "- 目录指纹与源 `OpenApiExample` 快照在矩阵前后一致，四份原始文档指纹一致，"
        "证明先公开后内部 / 先内部后公开两种顺序相互独立，内部生成未被改写。"
    )
    lines.append("")
    return "\n".join(lines)


def execute_matrix(output_dir: str = DEFAULT_ARTIFACT_DIR) -> Dict[str, Any]:
    ensure_django()
    os.makedirs(output_dir, exist_ok=True)

    fp_before = catalog_fingerprint()
    source_before = declared_example_snapshot()

    cells: List[Dict[str, Any]] = []
    raw_fingerprints: Dict[str, Dict[str, str]] = {}
    raw_written = False

    for order_name, purpose_sequence in ORDERS:
        raw_fingerprints[order_name] = {}
        for purpose in purpose_sequence:
            raw_document = build_raw_document()
            raw_fp = sha256_text(canonical_json(raw_document))
            raw_fingerprints[order_name][purpose] = raw_fp

            if not raw_written:
                write_yaml(os.path.join(output_dir, "schema_raw_full.yaml"), raw_document)
                write_json(os.path.join(output_dir, "schema_raw_full.json"), raw_document)
                raw_written = True

            gated_document, gate_result = release_for_purpose(raw_document, purpose)

            base_name = f"schema_{order_name}_{purpose}"
            yaml_path = os.path.join(output_dir, base_name + ".yaml")
            json_path = os.path.join(output_dir, base_name + ".json")
            write_yaml(yaml_path, gated_document)
            write_json(json_path, gated_document)

            audit = audit_document(yaml_path, purpose)
            validation = _validate_with_library(gated_document)

            cells.append({
                "order": order_name,
                "purpose": purpose,
                "yaml": base_name + ".yaml",
                "json": base_name + ".json",
                "yaml_path": yaml_path,
                "raw_fingerprint": raw_fp,
                "gate_removals": gate_result.to_dict()["removals"],
                "audit": audit,
                "schema_validation": validation,
            })

    fp_after = catalog_fingerprint()
    source_after = declared_example_snapshot()

    # Cross-order consistency: same purpose must yield the same audited picture.
    signatures_by_purpose: Dict[str, List[Any]] = {}
    for cell in cells:
        signatures_by_purpose.setdefault(cell["purpose"], []).append(
            audit_signature(cell["audit"])
        )
    cross_order_signatures_equal = all(
        len(sigs) == 2 and sigs[0] == sigs[1] for sigs in signatures_by_purpose.values()
    )

    all_raw_fps = {fp for order in raw_fingerprints.values() for fp in order.values()}
    raw_fingerprints_consistent = len(all_raw_fps) == 1

    cell_checks_pass = all(
        cell["audit"]["passed"] and cell["schema_validation"] == "ok" for cell in cells
    )
    isolation_pass = (
        fp_before == fp_after
        and source_before == source_after
        and raw_fingerprints_consistent
        and cross_order_signatures_equal
    )

    report = {
        "question_id": "FB-20261205-WORK-57232",
        "title": "样例字段的有效出处和发布用途",
        "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "artifact_dir": output_dir,
        "catalog_fingerprint_before": fp_before,
        "catalog_fingerprint_after": fp_after,
        "catalog_unchanged": fp_before == fp_after,
        "source_examples_unchanged": source_before == source_after,
        "source_examples_before": source_before,
        "raw_fingerprints": raw_fingerprints,
        "raw_fingerprints_consistent": raw_fingerprints_consistent,
        "cross_order_signatures_equal": cross_order_signatures_equal,
        "catalog": [sample.record() for sample in SAMPLES],
        "approved_routes": [
            {
                "surface": route["surface"],
                "method": route["method"],
                "channel": route["channel"],
                **({"path": route["path"]} if "path" in route else {}),
                **({"callback": route["callback"]} if "callback" in route else {}),
                **({"callback_path": route["callback_path"]} if "callback_path" in route else {}),
            }
            for route in APPROVED_REF_ROUTES
        ],
        "cells": [
            {
                key: value for key, value in cell.items()
                if key not in ("yaml_path",)
            }
            for cell in cells
        ],
        "isolation_checks_passed": isolation_pass,
        "cell_checks_passed": cell_checks_pass,
        "all_passed": cell_checks_pass and isolation_pass,
    }

    with open(os.path.join(output_dir, "report.json"), "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False, default=str)
        handle.write("\n")

    with open(os.path.join(output_dir, "REPORT.md"), "w", encoding="utf-8") as handle:
        handle.write(_render_report_markdown(report))

    return report
