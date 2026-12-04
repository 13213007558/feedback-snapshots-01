"""Release review gate for effective operation security requirements.

Structural OpenAPI validation only checks that a document is well formed:
both an empty ``security: []`` (explicitly public) and a removed
operation-level ``security`` key pass it. This gate instead reads the final
effective operation and records, per operation, whether its requirement is
inherited, explicitly public, explicitly scoped, or not reliably decidable,
together with the exact input document and location that decides it and
whether that input was signed off.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from openapi_spec_validator import validate
from openapi_spec_validator.exceptions import OpenAPIError

from overlay import ActionTrace
from overlay import apply_overlay
from overlay import load_document

BASELINE_ID = "baseline"
DECISION_INHERITED = "inherited"
DECISION_EXPLICIT_SCHEMES = "explicit-schemes"
DECISION_EXPLICIT_PUBLIC = "explicit-public"
DECISION_UNDETERMINED = "undetermined"

VERDICT_APPROVED = "approved"
VERDICT_NEEDS_REVIEW = "needs-review"
VERDICT_BLOCKED = "blocked"

EXIT_OK = 0
EXIT_NEEDS_REVIEW = 3
EXIT_BLOCKED = 4
EXIT_ERROR = 2


@dataclass(frozen=True)
class OperationFinding:
    operation_id: str
    path: str
    method: str
    decision: str
    effective_security: list[dict[str, list[str]]]
    basis_input: str
    basis_pointer: str
    basis_signed_off: bool
    verdict: str
    reason: str


@dataclass(frozen=True)
class ReviewReport:
    baseline: str
    overlay: str
    spec_validation_passed: bool
    spec_validation_error: str | None
    gate_verdict: str
    operations: list[OperationFinding]
    overlay_actions: list[ActionTrace]
    unsigned_inputs: list[str]


def _load_yaml(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def _load_sign_offs(path: Path) -> dict[str, dict[str, Any]]:
    with path.open(encoding="utf-8") as handle:
        ledger = json.load(handle)
    entries = ledger.get("inputs", {})
    if not isinstance(entries, dict):
        msg = "sign-off ledger 'inputs' must be an object"
        raise ValueError(msg)
    return entries


def _relative_id(base_dir: Path, path: Path) -> str:
    return str(path.resolve().relative_to(base_dir.resolve()))


def _last_trace_for(
    traces: list[ActionTrace],
    operation_pointer: str,
) -> ActionTrace | None:
    matching = [
        trace
        for trace in traces
        if trace.pointer == f"{operation_pointer}/security"
    ]
    return matching[-1] if matching else None


def _root_security_trace(traces: list[ActionTrace]) -> ActionTrace | None:
    matching = [
        trace for trace in traces if trace.pointer == "/security"
    ]
    return matching[-1] if matching else None


def _review_operation(
    method: str,
    path_item: str,
    operation: dict[str, Any],
    final_document: dict[str, Any],
    trace: ActionTrace | None,
    root_trace: ActionTrace | None,
    baseline_id: str,
    overlay_id: str,
    baseline_signed_off: bool,
    overlay_signed_off: bool,
) -> OperationFinding:
    operation_id = str(
        operation.get("operationId", f"{method.upper()} {path_item}")
    )
    pointer = f"/paths/~1{path_item.lstrip('/').replace('/', '~1')}/{method}"
    has_operation_security = "security" in operation
    root_security = final_document.get("security")

    if trace is not None:
        basis_input = overlay_id
        basis_pointer = trace.pointer
        if trace.action == "remove":
            basis_pointer = f"{basis_pointer} (removed)"
        signed_off = overlay_signed_off
    elif has_operation_security:
        basis_input = baseline_id
        basis_pointer = f"{pointer}/security"
        signed_off = baseline_signed_off
    elif root_security:
        basis_input = baseline_id
        basis_pointer = "/security"
        signed_off = baseline_signed_off
    elif root_trace is not None:
        basis_input = overlay_id
        basis_pointer = (
            f"{root_trace.pointer} (removed); no remaining security claim"
        )
        signed_off = overlay_signed_off
    else:
        basis_input = baseline_id
        basis_pointer = "none (no security claim in baseline)"
        signed_off = baseline_signed_off

    if has_operation_security:
        effective = operation["security"]
        if effective == []:
            decision = DECISION_EXPLICIT_PUBLIC
            reason = (
                "Final operation declares security: [], an explicit public "
                "override."
            )
        else:
            decision = DECISION_EXPLICIT_SCHEMES
            reason = "Final operation carries its own security requirement."
    elif root_security:
        effective = root_security
        decision = DECISION_INHERITED
        reason = (
            "Operation has no own security; the root-level requirement is "
            "inherited."
        )
    else:
        effective = []
        decision = DECISION_UNDETERMINED
        reason = (
            "No operation-level security remains and no root-level "
            "requirement exists, so the effective requirement cannot be "
            "reliably decided."
        )

    if decision == DECISION_UNDETERMINED:
        verdict = VERDICT_BLOCKED
    elif not signed_off:
        verdict = VERDICT_NEEDS_REVIEW
    else:
        verdict = VERDICT_APPROVED

    return OperationFinding(
        operation_id=operation_id,
        path=path_item,
        method=method,
        decision=decision,
        effective_security=effective,
        basis_input=basis_input,
        basis_pointer=basis_pointer,
        basis_signed_off=signed_off,
        verdict=verdict,
        reason=reason,
    )


def run_review(
    baseline_path: Path,
    overlay_path: Path,
    signoff_path: Path,
    workspace: Path,
) -> ReviewReport:
    baseline_doc = load_document(str(baseline_path))
    overlay_doc = load_document(str(overlay_path))
    sign_offs = _load_sign_offs(signoff_path)

    baseline_id = _relative_id(workspace, baseline_path)
    overlay_id = _relative_id(workspace, overlay_path)
    statuses = {
        baseline_id: sign_offs.get(baseline_id, {}).get("decision"),
        overlay_id: sign_offs.get(overlay_id, {}).get("decision"),
    }
    baseline_signed_off = statuses[baseline_id] == "approved"
    overlay_signed_off = statuses[overlay_id] == "approved"
    unsigned_inputs = sorted(
        input_id
        for input_id, decision in statuses.items()
        if decision != "approved"
    )

    final_doc = load_document(str(baseline_path))
    traces = apply_overlay(final_doc, overlay_doc)

    validation_error: str | None = None
    try:
        validate(final_doc)
        validation_passed = True
    except OpenAPIError as error:
        validation_passed = False
        validation_error = str(error)

    findings: list[OperationFinding] = []
    root_trace = _root_security_trace(traces)
    for path_item, path_item_doc in final_doc.get("paths", {}).items():
        if not isinstance(path_item_doc, dict):
            continue
        for method, operation in path_item_doc.items():
            if method == "parameters" or not isinstance(operation, dict):
                continue
            pointer = (
                f"/paths/~1{path_item.lstrip('/').replace('/', '~1')}/"
                f"{method}"
            )
            trace = _last_trace_for(traces, pointer)
            findings.append(
                _review_operation(
                    method,
                    path_item,
                    operation,
                    final_doc,
                    trace,
                    root_trace,
                    baseline_id,
                    overlay_id,
                    baseline_signed_off,
                    overlay_signed_off,
                )
            )

    if any(finding.verdict == VERDICT_BLOCKED for finding in findings):
        gate_verdict = VERDICT_BLOCKED
    elif any(finding.verdict == VERDICT_NEEDS_REVIEW for finding in findings):
        gate_verdict = VERDICT_NEEDS_REVIEW
    else:
        gate_verdict = VERDICT_APPROVED

    return ReviewReport(
        baseline=baseline_id,
        overlay=overlay_id,
        spec_validation_passed=validation_passed,
        spec_validation_error=validation_error,
        gate_verdict=gate_verdict,
        operations=findings,
        overlay_actions=traces,
        unsigned_inputs=unsigned_inputs,
    )


def _to_jsonable(report: ReviewReport) -> dict[str, Any]:
    data = asdict(report)
    data["operations"] = [asdict(item) for item in report.operations]
    data["overlay_actions"] = [asdict(item) for item in report.overlay_actions]
    return data


def render_markdown(report: ReviewReport) -> str:
    lines = [
        "# Release security review",
        "",
        f"- Baseline input: `{report.baseline}`",
        f"- Overlay input: `{report.overlay}`",
        f"- OpenAPI structural validation: "
        f"{'PASS' if report.spec_validation_passed else 'FAIL'}",
        f"- Release gate verdict: **{report.gate_verdict}**",
    ]
    if report.unsigned_inputs:
        joined = ", ".join(f"`{item}`" for item in report.unsigned_inputs)
        lines.append(f"- Inputs without an approved sign-off: {joined}")
    lines.append("")
    lines.append("## Operations")
    lines.append("")
    lines.append(
        "| Operation | Decision | Effective security | Basis input | "
        "Basis location | Basis signed off | Verdict |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for finding in report.operations:
        security = json.dumps(finding.effective_security)
        lines.append(
            f"| `{finding.operation_id}` | {finding.decision} | "
            f"`{security}` | `{finding.basis_input}` | "
            f"`{finding.basis_pointer}` | "
            f"{'yes' if finding.basis_signed_off else 'no'} | "
            f"{finding.verdict} |"
        )
        lines.append(f"| | | {finding.reason} | | | | |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("overlay", type=Path)
    parser.add_argument("signoffs", type=Path)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path.cwd(),
        help="Root used to render input ids and match sign-off entries.",
    )
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--markdown-out", type=Path)
    args = parser.parse_args(argv)

    report = run_review(
        args.baseline,
        args.overlay,
        args.signoffs,
        args.workspace,
    )
    if args.json_out:
        args.json_out.write_text(
            json.dumps(_to_jsonable(report), indent=2) + "\n",
            encoding="utf-8",
        )
    if args.markdown_out:
        args.markdown_out.write_text(
            render_markdown(report),
            encoding="utf-8",
        )

    print(render_markdown(report))
    if report.gate_verdict == VERDICT_APPROVED:
        return EXIT_OK
    if report.gate_verdict == VERDICT_NEEDS_REVIEW:
        return EXIT_NEEDS_REVIEW
    return EXIT_BLOCKED


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, yaml.YAMLError) as error:
        print(f"review failed: {error}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
