"""Repeatable migration acceptance for the validator upgrade.

Compares automatic version discovery with explicit validator selection,
proves what each adopted validator actually enforces, and reconciles
release approvals granted before the upgrade. A prior PASS may be
carried over only when the same constraint is verified again under the
adopted semantics of the same entry.
"""

import argparse
import json
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema_path.typing import Schema
from openapi_schema_validator.validators import OAS30Validator
from openapi_schema_validator.validators import OAS31Validator
from openapi_schema_validator.validators import OAS32Validator

from openapi_spec_validator import OpenAPIV2SpecValidator
from openapi_spec_validator import OpenAPIV3SpecValidator
from openapi_spec_validator import OpenAPIV30SpecValidator
from openapi_spec_validator import OpenAPIV31SpecValidator
from openapi_spec_validator import OpenAPIV32SpecValidator
from openapi_spec_validator import __version__
from openapi_spec_validator import schemas
from openapi_spec_validator.readers import read_from_filename
from openapi_spec_validator.shortcuts import get_validator_cls
from openapi_spec_validator.shortcuts import validate
from openapi_spec_validator.validation import openapi_spec_validator_proxy
from openapi_spec_validator.validation.exceptions import ValidatorDetectError
from openapi_spec_validator.validation.types import SpecValidatorType
from openapi_spec_validator.versions import consts as versions
from openapi_spec_validator.versions.datatypes import SpecVersion
from openapi_spec_validator.versions.exceptions import OpenAPIVersionNotFound
from openapi_spec_validator.versions.shortcuts import get_spec_version

HERE = Path(__file__).resolve().parent
FIXTURES_DIR = HERE / "fixtures"
APPROVALS_PATH = HERE / "approvals.json"
GOLDEN_PATH = HERE / "report.golden.json"

SPEC_VERSION_NAMES = {
    versions.OPENAPIV2: "OpenAPIV2.0",
    versions.OPENAPIV30: "OpenAPIV3.0",
    versions.OPENAPIV31: "OpenAPIV3.1",
    versions.OPENAPIV32: "OpenAPIV3.2",
}

CLASS_TO_VERSION: dict[SpecValidatorType, SpecVersion] = {
    OpenAPIV2SpecValidator: versions.OPENAPIV2,
    OpenAPIV30SpecValidator: versions.OPENAPIV30,
    OpenAPIV31SpecValidator: versions.OPENAPIV31,
    OpenAPIV32SpecValidator: versions.OPENAPIV32,
}

CLASS_TO_META_SCHEMA: dict[SpecValidatorType, Any] = {
    OpenAPIV2SpecValidator: schemas.schema_v2,
    OpenAPIV30SpecValidator: schemas.schema_v30,
    OpenAPIV31SpecValidator: schemas.schema_v31,
    OpenAPIV32SpecValidator: schemas.schema_v32,
}

VALUE_VALIDATOR_NAMES = {
    OAS30Validator: "OAS30",
    OAS31Validator: "OAS31",
    OAS32Validator: "OAS32",
}


@dataclass(frozen=True)
class Entry:
    name: str
    cls: SpecValidatorType | None
    mode: str


ENTRIES: list[Entry] = [
    Entry("detect", None, "auto-detect"),
    Entry("2.0", OpenAPIV2SpecValidator, "explicit"),
    Entry("3.0", OpenAPIV30SpecValidator, "explicit"),
    Entry("3.1", OpenAPIV31SpecValidator, "explicit"),
    Entry("3.2", OpenAPIV32SpecValidator, "explicit"),
    Entry("alias", OpenAPIV3SpecValidator, "explicit-alias"),
]


@dataclass(frozen=True)
class Fixture:
    key: str
    filename: str
    intent: str
    constraint: str
    pointer: str | None = None
    header_key: str = "openapi"


FIXTURES: list[Fixture] = [
    Fixture(
        key="nullable_legacy_3_0",
        filename="nullable_legacy_3_0.yaml",
        intent="nullable field accepts null",
        constraint="null-accepted",
        pointer="/components/schemas/Profile/properties/nickname",
    ),
    Fixture(
        key="nullable_modern_3_1",
        filename="nullable_modern_3_1.yaml",
        intent="nullable field accepts null",
        constraint="null-accepted",
        pointer="/components/schemas/Profile/properties/nickname",
    ),
    Fixture(
        key="nullable_legacy_3_1_header_only",
        filename="nullable_legacy_3_1_header_only.yaml",
        intent="nullable field accepts null",
        constraint="null-accepted",
        pointer="/components/schemas/Profile/properties/nickname",
    ),
    Fixture(
        key="query_operation_3_2",
        filename="query_operation_3_2.yaml",
        intent="query operation is a first-class operation",
        constraint="query-operation-supported",
    ),
    Fixture(
        key="legacy_swagger_2_0",
        filename="legacy_swagger_2_0.yaml",
        intent="legacy Swagger 2.0 document stays valid",
        constraint="document-valid",
        header_key="swagger",
    ),
]

QUERY_PROBE_DOC: Schema = {
    "openapi": "3.2.0",
    "info": {"title": "Query probe", "version": "1.0.0"},
    "paths": {
        "/items/{item_id}": {
            "query": {
                "responses": {"200": {"description": "ok"}},
            },
        },
    },
}
QUERY_PROBE_MARKER = "for 'query' operation"


def load_fixture(fixture: Fixture) -> Schema:
    spec, _ = read_from_filename(str(FIXTURES_DIR / fixture.filename))
    if not isinstance(spec, dict):
        raise TypeError(f"{fixture.filename} did not read as a mapping")
    return spec


def declared_version(spec: Schema, header_key: str) -> str:
    value = spec.get(header_key)
    return value if isinstance(value, str) else repr(value)


def value_semantics(cls: SpecValidatorType) -> str:
    checker = cls.keyword_validators["default"].value_validator_cls
    fallback = getattr(checker, "__name__", "?")
    return VALUE_VALIDATOR_NAMES.get(checker, fallback)


def meta_schema_id(cls: SpecValidatorType) -> str:
    schema = CLASS_TO_META_SCHEMA[cls]
    meta_id = schema.get("$id")
    if meta_id:
        return str(meta_id)
    draft = schema.get("$schema")
    return f"draft:{draft}" if draft else "unknown"


def semantics_fingerprint(cls: SpecValidatorType) -> str:
    spec_version = SPEC_VERSION_NAMES[CLASS_TO_VERSION[cls]]
    return f"{spec_version}|{value_semantics(cls)}"


def resolve_entry_cls(
    entry: Entry, spec: Schema
) -> tuple[SpecValidatorType | None, str | None]:
    if entry.cls is not None:
        return entry.cls, None
    try:
        return get_validator_cls(spec), None
    except ValidatorDetectError as exc:
        return None, f"{type(exc).__name__}: {exc}"


def discover_version(spec: Schema) -> str:
    try:
        return SPEC_VERSION_NAMES[get_spec_version(spec)]
    except OpenAPIVersionNotFound:
        return "NOT-FOUND"


def resolve_pointer(spec: Schema, pointer: str) -> Any:
    node: Any = spec
    for part in pointer.split("/")[1:]:
        node = node[part]
    return node


def probe_null(
    fixture: Fixture, spec: Schema, cls: SpecValidatorType
) -> dict[str, Any]:
    checker = cls.keyword_validators["default"]
    value_cls = checker.value_validator_cls
    value_meta = value_cls.__name__
    try:
        validator = value_cls(
            resolve_pointer(spec, fixture.pointer or ""),
            format_checker=checker.value_validator_format_checker,
        )
        errors = list(validator.iter_errors(None))
    except TypeError as exc:
        return {
            "verified": "incompatible",
            "evidence": (
                f"adopted {value_meta} cannot evaluate this schema: {exc}"
            ),
        }
    return {
        "verified": not errors,
        "evidence": errors[0].message if errors else "null instance accepted",
    }


def probe_query(cls: SpecValidatorType) -> dict[str, Any]:
    errors = list(cls(QUERY_PROBE_DOC).iter_errors())
    messages = [str(err.message) for err in errors]
    matched = [m for m in messages if QUERY_PROBE_MARKER in m]
    return {
        "verified": bool(matched),
        "evidence": (
            matched[0]
            if matched
            else "query member was not traversed as an operation"
        ),
    }


def verify_constraint(
    fixture: Fixture, spec: Schema, cls: SpecValidatorType, decision: str
) -> dict[str, Any]:
    if fixture.constraint == "null-accepted":
        return probe_null(fixture, spec, cls)
    if fixture.constraint == "query-operation-supported":
        return probe_query(cls)
    if fixture.constraint == "document-valid":
        return {
            "verified": decision == "PASS",
            "evidence": (
                "document verdict is the constraint for a legacy baseline"
            ),
        }
    raise ValueError(f"unknown constraint {fixture.constraint!r}")


def run_case(fixture: Fixture, spec: Schema, entry: Entry) -> dict[str, Any]:
    input_version = declared_version(spec, fixture.header_key)
    discovered = discover_version(spec)
    cls, detect_error = resolve_entry_cls(entry, spec)

    case: dict[str, Any] = {
        "fixture": fixture.key,
        "constraint": fixture.constraint,
        "entry": entry.name,
        "entry_mode": entry.mode,
        "input_version": input_version,
        "discovered_version": discovered,
        "legacy_proxy_target": canon_legacy(spec),
        "adopted_validator": None,
        "adopted_version": None,
        "value_semantics": None,
        "semantics_fingerprint": None,
        "meta_schema": None,
        "discovery_override": None,
        "decision": "ERROR",
        "error": detect_error,
    }

    if cls is None:
        case["constraint_probe"] = {
            "verified": False,
            "evidence": "no validator adopted",
        }
        return case

    adopted_version = SPEC_VERSION_NAMES[CLASS_TO_VERSION[cls]]
    case.update(
        {
            "adopted_validator": cls.__name__,
            "adopted_version": adopted_version,
            "value_semantics": value_semantics(cls),
            "semantics_fingerprint": semantics_fingerprint(cls),
            "meta_schema": meta_schema_id(cls),
            "discovery_override": (
                discovered != "NOT-FOUND" and discovered != adopted_version
            ),
        }
    )

    try:
        validate(spec, cls=cls)
    except Exception as exc:
        case["decision"] = "FAIL"
        case["error"] = f"{type(exc).__name__}: {str(exc).splitlines()[0]}"
    else:
        case["decision"] = "PASS"
        case["error"] = None

    case["constraint_probe"] = verify_constraint(
        fixture, spec, cls, case["decision"]
    )
    return case


def build_matrix() -> tuple[list[dict[str, Any]], dict[str, Schema]]:
    specs: dict[str, Schema] = {}
    matrix: list[dict[str, Any]] = []
    for fixture in FIXTURES:
        spec = load_fixture(fixture)
        specs[fixture.key] = spec
        for entry in ENTRIES:
            matrix.append(run_case(fixture, spec, entry))
    return matrix, specs


def canon_legacy(spec: Schema) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            proxy = openapi_spec_validator_proxy.detect(spec)
        except ValidatorDetectError:
            return "REJECT"
    return SPEC_VERSION_NAMES[CLASS_TO_VERSION[proxy.cls]]


def canon_new(spec: Schema) -> str:
    try:
        return SPEC_VERSION_NAMES[get_spec_version(spec)]
    except OpenAPIVersionNotFound:
        return "REJECT"


def discovery_row(label: str, spec: Schema, header: str) -> dict[str, Any]:
    new = canon_new(spec)
    legacy = canon_legacy(spec)
    return {
        "input_version": header,
        "finder": new,
        "legacy_proxy": legacy,
        "agree": new == legacy,
        "row": label,
    }


def build_discovery(specs: dict[str, Schema]) -> dict[str, Any]:
    fixtures = []
    for fixture in FIXTURES:
        spec = specs[fixture.key]
        row = discovery_row(
            fixture.key,
            spec,
            declared_version(spec, fixture.header_key),
        )
        fixtures.append(row)

    divergence_docs = [
        ("swagger-2.0", {"swagger": "2.0"}),
        ("openapi-3.0", {"openapi": "3.0.3"}),
        ("openapi-3.1", {"openapi": "3.1.0"}),
        ("openapi-3.2", {"openapi": "3.2.0"}),
        ("openapi-3.10", {"openapi": "3.10.0"}),
        ("openapi-4.0", {"openapi": "4.0.0"}),
    ]
    divergence = [
        discovery_row(label, spec, declared_version(spec, next(iter(spec))))
        for label, spec in divergence_docs
    ]
    return {"fixtures": fixtures, "divergence": divergence}


def load_approvals() -> list[dict[str, Any]]:
    data = json.loads(APPROVALS_PATH.read_text(encoding="utf-8"))
    return data["approvals"]


def reconcile_approvals(matrix: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_key = {(case["fixture"], case["entry"]): case for case in matrix}
    reconciliations = []
    for approval in load_approvals():
        case = by_key.get((approval["fixture"], approval["entry"]))
        record = {
            "id": approval["id"],
            "fixture": approval["fixture"],
            "entry": approval["entry"],
            "constraint": approval["constraint"],
            "approved_input_version": approval["input_version"],
            "approved_semantics": approval["semantics"],
            "approved_basis": approval["basis"],
            "approved_decision": approval["decision"],
            "current_input_version": None,
            "current_semantics": None,
            "current_basis": None,
            "current_decision": None,
            "status": None,
            "reason": None,
        }
        if case is None:
            record["status"] = "LAPSED-MISSING"
            record["reason"] = "no current case for this fixture/entry"
            reconciliations.append(record)
            continue

        record.update(
            {
                "current_input_version": case["input_version"],
                "current_semantics": case["semantics_fingerprint"],
                "current_basis": "constraint-probe",
                "current_decision": case["decision"],
            }
        )
        if approval["semantics"] != case["semantics_fingerprint"]:
            record["status"] = "LAPSED-ENTRY"
            record["reason"] = (
                f"entry now adopts {case['semantics_fingerprint']} "
                f"instead of {approval['semantics']}"
            )
        elif approval["input_version"] != case["input_version"]:
            record["status"] = "LAPSED-VERSION"
            record["reason"] = (
                f"fixture header is now {case['input_version']} "
                f"instead of {approval['input_version']}"
            )
        elif case["decision"] != approval["decision"]:
            record["status"] = "LAPSED-VERDICT"
            record["reason"] = (
                f"document decision is now {case['decision']} "
                f"instead of {approval['decision']}"
            )
        elif case["constraint_probe"]["verified"] is not True:
            record["status"] = "LAPSED-CONSTRAINT"
            record["reason"] = (
                f"{approval['constraint']} not verified under "
                f"{case['semantics_fingerprint']}: "
                f"{case['constraint_probe']['evidence']}"
            )
        elif approval["basis"] == "constraint-probe":
            record["status"] = "CARRIED"
            record["reason"] = "same constraint re-proved at the same entry"
        else:
            record["status"] = "REVERIFIED-CARRIED"
            record["reason"] = (
                "prior document-verdict approval now backed by a direct "
                "constraint probe at the same entry"
            )
        reconciliations.append(record)
    return reconciliations


def build_report() -> dict[str, Any]:
    matrix, specs = build_matrix()
    discovery = build_discovery(specs)
    approvals = reconcile_approvals(matrix)
    summary = {
        "cases": len(matrix),
        "verdict_pass": sum(1 for c in matrix if c["decision"] == "PASS"),
        "constraint_verified": sum(
            1 for c in matrix if c["constraint_probe"]["verified"] is True
        ),
        "constraint_incompatible": sum(
            1
            for c in matrix
            if c["constraint_probe"]["verified"] == "incompatible"
        ),
        "approvals_carried": sum(
            1
            for a in approvals
            if a["status"] in {"CARRIED", "REVERIFIED-CARRIED"}
        ),
        "approvals_lapsed": sum(
            1 for a in approvals if a["status"].startswith("LAPSED")
        ),
        "discovery_divergences": sum(
            1
            for d in discovery["fixtures"] + discovery["divergence"]
            if not d["agree"]
        ),
    }
    return {
        "_meta": {
            "tool_version": __version__,
            "schema_version": 1,
        },
        "fixtures": [
            {
                "key": f.key,
                "intent": f.intent,
                "constraint": f.constraint,
            }
            for f in FIXTURES
        ],
        "matrix": matrix,
        "discovery": discovery,
        "approvals": approvals,
        "summary": summary,
    }


def print_matrix(report: dict[str, Any]) -> None:
    rows = report["matrix"]
    header = (
        f"{'fixture':34} {'entry':6} {'input':7} {'adopted':10} "
        f"{'value':7} {'verdict':7} {'constraint':12} {'override'}"
    )
    print(header)
    print("-" * len(header))
    for row in rows:
        probe = row["constraint_probe"]["verified"]
        constraint = "verified" if probe is True else str(probe)
        override = (
            "yes" if row["discovery_override"] else "no"
            if row["discovery_override"] is not None
            else "-"
        )
        print(
            f"{row['fixture']:34} {row['entry']:6} {row['input_version']:7} "
            f"{row['adopted_version'] or '-':10} "
            f"{row['value_semantics'] or '-':7} {row['decision']:7} "
            f"{constraint:12} {override}"
        )


def print_approvals(report: dict[str, Any]) -> None:
    print()
    print("Release approval reconciliation")
    print("-" * 80)
    for approval in report["approvals"]:
        print(
            f"{approval['id']} {approval['fixture']} [{approval['entry']}] "
            f"{approval['status']}"
        )
        print(f"    reason: {approval['reason']}")
    lapsed = [
        a for a in report["approvals"] if a["status"].startswith("LAPSED")
    ]
    if lapsed:
        print()
        print("Lapsed approvals (must be re-approved before release):")
        for approval in lapsed:
            print(
                f"  - {approval['id']} {approval['fixture']} "
                f"@ {approval['entry']}"
            )


def print_discovery(report: dict[str, Any]) -> None:
    print()
    print("Version discovery reconciliation")
    print("-" * 80)
    print(f"{'input':10} {'finder':12} {'legacy proxy':28} agree")
    for row in report["discovery"]["divergence"]:
        print(
            f"{row['input_version']:10} {row['finder']:12} "
            f"{row['legacy_proxy']:28} {'yes' if row['agree'] else 'NO'}"
        )


def canonical(report: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in report.items() if key != "_meta"}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Repeatable migration acceptance matrix."
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write/refresh report.golden.json from the current run.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Compare the current run with report.golden.json.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit the full JSON report instead of tables.",
    )
    parser.add_argument(
        "--release-gate",
        action="store_true",
        help="Exit 1 if any prior approval lapsed.",
    )
    args = parser.parse_args(argv)

    report = build_report()

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_matrix(report)
        print_discovery(report)
        print_approvals(report)
        print()
        print("Summary:", json.dumps(report["summary"], sort_keys=True))

    status = 0
    if args.write:
        GOLDEN_PATH.write_text(
            json.dumps(canonical(report), indent=2) + "\n", encoding="utf-8"
        )
        if not args.json:
            print(f"\nWrote {GOLDEN_PATH.name}")
    if args.check:
        golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
        current = canonical(report)
        if current != golden:
            print(
                "Golden mismatch: behavior changed since the baseline.",
                file=sys.stderr,
            )
            status = 1
        elif not args.json:
            print("\nGolden match.")
    if args.release_gate:
        lapsed = [
            a for a in report["approvals"] if a["status"].startswith("LAPSED")
        ]
        if lapsed:
            print(
                f"Release blocked: {len(lapsed)} prior approval(s) lapsed.",
                file=sys.stderr,
            )
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
