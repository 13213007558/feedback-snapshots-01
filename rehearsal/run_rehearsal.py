#!/usr/bin/env python3
"""Rehearsal: pin down which operation + security a real request hits.

Runs real requests through openapi-core's own request unmarshaller, records the
matched PathOperationServer tuple, the resolved security dict, and the raw
validation errors. Emits a table on stdout and evidence JSON for diffing.

Run:  python3 run_rehearsal.py          (exit 0 = observed == expected)
      python3 run_rehearsal.py --json   (machine-readable evidence only)
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from typing import Any

from jsonschema_path import SchemaPath
from openapi_core.testing import MockRequest
from openapi_core.templating.paths.exceptions import PathError
from openapi_core.templating.paths.iterators import TemplatePathsIterator
from openapi_core.unmarshalling.request.unmarshallers import V30RequestUnmarshaller
from openapi_spec_validator.readers import read_from_filename


def as_value(node):
    """Render a jsonschema_path node as plain JSON-able data."""
    if hasattr(node, "read_value"):
        return node.read_value()
    return node

HOST = "https://gateway.example.com"
SPEC_FILE = "gateway.openapi.yaml"


@dataclass
class Case:
    cid: str
    method: str
    path: str
    headers: dict[str, str]
    args: dict[str, str]
    note: str
    # recorded expectation from this library version
    expect_operation: str | None
    expect_find_error: str | None
    expect_security: dict[str, Any] | None
    expect_errors: list[str]


def load_spec() -> SchemaPath:
    spec_dict, base_uri = read_from_filename(SPEC_FILE)
    return SchemaPath.from_dict(spec_dict, base_uri=base_uri)


CASES = [
    # A: same final URL, two different (path key, server) decompositions
    Case("A1", "get", "/alpha/v1/tariff-quotes/42", {"X-Beta-Key": "beta"},
         {}, "literal-prefix path; spec-level server",
         "alpha.getTariffQuote", None, None, ["SecurityValidationError<SecurityNotFound>"]),
    Case("A2", "get", "/alpha/v1/tariff-quotes/42", {"alpha_key": "alpha"},
         {"alpha_key": "alpha"}, "same URL, credentials for alpha",
         "alpha.getTariffQuote", None, {"alpha_key": "alpha"}, []),
    Case("A3", "get", "/alpha/v1/tariff-quotes/42", {"X-Beta-Key": "beta"},
         {}, "same URL, credentials that only beta expects",
         "alpha.getTariffQuote", None, None, ["SecurityValidationError<SecurityNotFound>"]),

    # B: literal path key vs template path key, same URL, different method
    Case("B1", "get", "/ledger-entries/current", {"X-Ledger-Read": "read"},
         {}, "GET hits literal path key; no template substitute",
         "ledger.getCurrentEntry", None, {"ledger_read": "read"}, []),
    Case("B2", "post", "/ledger-entries/current", {"X-Ledger-Write": "write"},
         {}, "POST falls through to template path key; entry_id=current",
         "ledger.postEntry", None, {"ledger_write": "write"}, []),
    Case("B3", "put", "/ledger-entries/current", {},
         {}, "unregistered method on literal path is not rescued by template",
         None, "OperationNotFound", None, ["OperationNotFound"]),

    # C: same URL, server gate decides which path key is even considered
    Case("C1", "get", "/settlements/current", {"X-Beta-Key": "beta"},
         {}, "literal path key wins path search, then its server gate fails",
         None, "ServerNotFound", None, ["ServerNotFound"]),
    Case("C2", "get", "/beta/v2/settlements/current", {"X-Beta-Key": "beta"},
         {}, "same literal key, URL now matches its beta/v2 server",
         "beta.getSettlementCurrent", None, {"beta_key": "beta"}, []),
    Case("C3", "get", "/alpha/v1/settlements/42", {"alpha_key": "alpha"},
         {"alpha_key": "alpha"}, "template key under alpha/v1 server",
         "alpha.getSettlement", None, {"alpha_key": "alpha"}, []),

    # D: security is an OR-list, evaluated first-success-wins
    Case("D1", "get", "/quota-buckets/7", {"quota_read": "q"},
         {"quota_read": "q"}, "first OR alternative (query apiKey) satisfies",
         "quota.getBucket", None, {"quota_read": "q"}, []),
    Case("D2", "get", "/quota-buckets/7", {"Authorization": "Bearer tok"},
         {}, "second OR alternative (bearer) satisfies",
         "quota.getBucket", None, {"quota_admin_bearer": "tok"}, []),
    Case("D3", "get", "/quota-buckets/7", {"Authorization": "Bearer tok", "quota_read": "q"},
         {"quota_read": "q"}, "both alternatives present; first one wins",
         "quota.getBucket", None, {"quota_read": "q"}, []),
    Case("D4", "get", "/quota-buckets/7", {},
         {}, "no alternative satisfied",
         "quota.getBucket", None, None, ["SecurityValidationError<SecurityNotFound>"]),
    Case("F1", "post", "/quota-buckets/7", {},
         {}, "explicit security: [] means public",
         "quota.resetBucket", None, {}, []),

    # E: requirement names a scheme absent from components
    Case("E1", "get", "/reconciliation-runs/9", {},
         {}, "declared scheme exists but no credential supplied",
         "recon.getRun", None, None, ["SecurityValidationError<SecurityNotFound>"]),
    Case("E2", "get", "/audit-trails/123", {},
         {}, "dangling scheme reference is silently satisfied",
         "audit.getTrail", None, {"audit_reader": None}, []),

    # G: path-level servers override operation-level servers
    Case("G1", "get", "/escalation-queue/1", {"X-Queue-Key": "q"},
         {}, "op-level https://op.example.com never considered; path-level wins",
         None, "ServerNotFound", None, ["ServerNotFound"]),
    Case("G2", "get", "https://path.example.com/escalation-queue/1",
         {"X-Queue-Key": "q"}, {}, "path-level server is the one that matches",
         "queue.getEscalation", None, {"queue_key": "q"}, []),
]


def probe(spec: SchemaPath, case: Case) -> dict[str, Any]:
    """Run a real unmarshal; capture operation, server, security, errors."""
    unmarshaller = V30RequestUnmarshaller(spec)
    finder = unmarshaller.path_finder

    if case.path.startswith("https://"):
        parsed = case.path
        slash = parsed.index("/", parsed.index("//") + 2)
        host, path = parsed[:slash], parsed[slash:]
        full_url = parsed
    else:
        host, path = HOST, case.path
        full_url = HOST + case.path

    find_error = None
    operation = path_key = server = None
    operation_path = None
    path_variables: dict[str, str] = {}
    try:
        found = finder.find(case.method, full_url)
        operation = found.operation.get("operationId")
        operation_path = found.operation
        path_key = found.path.parts[1]
        server = found.server.get("url")
        path_variables = found.path_result.variables or {}
    except PathError as exc:
        find_error = type(exc).__name__

    request = MockRequest(
        host, case.method, path, args=case.args, headers=case.headers
    )
    result = unmarshaller.unmarshal(request)

    candidates = []
    paths_iter = TemplatePathsIterator("paths")(full_url, spec, base_url=None)
    for path_item, path_result in paths_iter:
        declared = None
        if case.method in path_item and "security" in path_item[case.method]:
            declared = as_value(path_item[case.method].get("security"))
        elif "security" in spec:
            declared = as_value(spec.get("security"))
        candidates.append({
            "path_key": path_item.parts[1],
            "method_present": case.method in path_item,
            "path_variables": path_result.variables or {},
            "security_declared": declared,
        })

    errors = [
        f"{type(e).__name__}<{type(e.__cause__).__name__}>"
        if e.__cause__ is not None
        else type(e).__name__
        for e in result.errors
    ]
    return {
        "id": case.cid,
        "note": case.note,
        "request": {
            "method": case.method.upper(),
            "url": full_url,
            "headers": case.headers,
            "query": case.args,
        },
        "matched": {
            "operationId": operation,
            "path_key": path_key,
            "server": server,
            "path_variables": path_variables,
            "find_error": find_error,
        },
        "security_declared": (
            as_value(operation_path.get("security"))
            if operation_path is not None and "security" in operation_path
            else None
        ),
        "spec_security_default": (
            as_value(spec.get("security")) if "security" in spec else None
        ),
        "security_effective": result.security,
        "candidates": candidates,
        "errors": errors,
        "verdict": _verdict(operation, find_error, result.security, errors),
    }


def _verdict(operation, find_error, security, errors) -> str:
    if find_error:
        return f"NO OPERATION ({find_error})"
    if errors:
        return "REJECTED"
    if security:
        return "ACCEPTED with " + "+".join(security)
    return "ACCEPTED without credentials"


def compare(case: Case, observed: dict[str, Any]) -> list[str]:
    problems = []
    m = observed["matched"]
    if m["operationId"] != case.expect_operation:
        problems.append(f"operation {m['operationId']!r} != {case.expect_operation!r}")
    if m["find_error"] != case.expect_find_error:
        problems.append(f"find_error {m['find_error']!r} != {case.expect_find_error!r}")
    if observed["security_effective"] != case.expect_security:
        problems.append(
            f"security {observed['security_effective']!r} != {case.expect_security!r}"
        )
    if observed["errors"] != case.expect_errors:
        problems.append(f"errors {observed['errors']!r} != {case.expect_errors!r}")
    return problems


def main() -> int:
    spec = load_spec()
    rows = []
    failures = []
    for case in CASES:
        observed = probe(spec, case)
        problems = compare(case, observed)
        observed["expectation_ok"] = not problems
        if problems:
            observed["expectation_problems"] = problems
            failures.append((case.cid, problems))
        rows.append(observed)

    if "--json" in sys.argv:
        print(json.dumps({"spec": SPEC_FILE, "cases": rows}, indent=2))
        return 1 if failures else 0

    print(f"spec={SPEC_FILE}  host={HOST}  openapi-core pinned run\n")
    for row in rows:
        req = row["request"]
        print(f"{row['id']:3} {req['method']:5} {req['url']}")
        print(f"    operation : {row['matched']['operationId']!r}  "
              f"path_key={row['matched']['path_key']!r}  "
              f"server={row['matched']['server']!r}")
        print(f"    declared  : {row['security_declared']!r}")
        print(f"    security  : {row['security_effective']!r}")
        alt = [c for c in row["candidates"] if c["path_key"] != row["matched"]["path_key"]]
        if alt:
            print("    also match: " + "; ".join(
                f"{c['path_key']} (method={c['method_present']}, declared={c['security_declared']})"
                for c in alt
            ))
        print(f"    errors    : {row['errors'] or 'none'}")
        print(f"    verdict   : {row['verdict']}")
        if not row["expectation_ok"]:
            print(f"    !! expectation drift: {row['expectation_problems']}")
        print()
    print(f"{len(rows)} cases, {len(failures)} with expectation drift")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
