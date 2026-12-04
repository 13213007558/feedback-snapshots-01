"""Route-vs-documentation reconciliation engine.

The audit always starts from the live Flask routing table and only then looks
at the generated OpenAPI document. This ordering is what makes the output
usable as forensics: a missing operation is classified against ground truth
(the route that actually serves traffic), not against the document under test.

Three independent sources are cross-checked:

- ``app.url_map``  : the routes Flask will actually dispatch (ground truth)
- ``api.spec``     : the generated OpenAPI document (the artifact under review)
- ``ApprovalLedger``: human approvals and declared-but-unmounted candidates

Findings fall into four mutually exclusive categories:

- ``DOCUMENTED``     : mounted, callable, and present in the spec
- ``INTENTIONAL``    : mounted and callable, but approved for removal
- ``DECLARATION_LOST``: mounted and callable, yet absent with no approval
- ``UNMOUNTED``      : declared view that no route serves (404 at runtime)
"""

import importlib
import inspect
import json
import re
from dataclasses import asdict, dataclass, field

from flask import Flask

from flask_smorest import Blueprint as SmorestBlueprint

from .manifest import ApprovalLedger

_RE_URL = re.compile(r"<(?:[^:<>]+:)?([^<>]+)>")
_DOC_BLUEPRINTS = ("api-docs",)
# Browsing/built-in verbs that never represent a declared API operation.
_NON_OPERATION_METHODS = {"OPTIONS", "HEAD"}

DOCUMENTED = "documented"
INTENTIONAL = "intentional_omission"
DECLARATION_LOST = "declaration_lost"
UNMOUNTED = "unmounted"

# Human-readable explanation for each verdict, including where in the
# flask-smorest documentation chain the divergence appears.
VERDICT_EXPLANATION = {
    DOCUMENTED: (
        "Route is mounted, answers at runtime, and an operation exists in the "
        "generated spec. The full chain _apidoc -> Blueprint._docs -> "
        "register_views_in_doc -> spec.path is intact."
    ),
    INTENTIONAL: (
        "Route is mounted and answers at runtime, but the operation was "
        "removed from the spec after an explicit approval. The documentation "
        "chain produced the operation; apply_approved_suppressions deleted it "
        "on purpose. This is a deliberate omission, not a documentation bug."
    ),
    DECLARATION_LOST: (
        "Route is mounted and answers at runtime, yet the spec has no "
        "operation and no approval exists. The view never entered the "
        "flask-smorest chain (no _apidoc entry), typically because it was "
        "registered through a plain flask.Blueprint. The declaration is lost."
    ),
    UNMOUNTED: (
        "A documented view exists in source and in the declaration ledger, but "
        "no Flask rule serves it. A runtime request returns 404. The "
        "documentation metadata exists without a backing route."
    ),
}


def flaskpath2openapi(path: str) -> str:
    """Convert a Flask rule to an OpenAPI path (mirrors smorest's plugin)."""
    return _RE_URL.sub(r"{\1}", path)


@dataclass
class Finding:
    """One (path, method) row of the reconciliation table."""

    path: str
    method: str
    status: str
    endpoint: str | None
    view_func: str | None
    view_source: str | None
    blueprint: str | None
    smorest_blueprint: bool
    in_url_map: bool
    in_spec: bool
    runtime_status: int | None
    rule: str | None
    doc_chain: list[str] = field(default_factory=list)
    approval_ticket: str | None = None
    note: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return self.path, self.method.lower()

    def to_dict(self) -> dict:
        data = asdict(self)
        data["explanation"] = VERDICT_EXPLANATION[self.status]
        return data


def _unwrap(func):
    """Follow wrapper chains (e.g. ``@blp.doc``) back to the original view."""
    seen = set()
    while hasattr(func, "__wrapped__") and id(func) not in seen:
        seen.add(id(func))
        func = func.__wrapped__
    return func


def _view_location(view_func) -> tuple[str | None, str | None]:
    """Return (qualified name, file:line) for a view function when available."""
    if view_func is None:
        return None, None
    func = _unwrap(getattr(view_func, "__func__", view_func))
    name = getattr(func, "__qualname__", getattr(func, "__name__", repr(func)))
    module = getattr(func, "__module__", None)
    qualified = f"{module}.{name}" if module else name
    try:
        source_file = inspect.getsourcefile(func)
        line = inspect.getsourcelines(func)[1]
        location = f"{source_file}:{line}"
    except (OSError, TypeError):
        location = None
    return qualified, location


def _probe_path(rule) -> str:
    """Build a concrete, type-valid URL from a rule's path arguments."""
    path = rule.rule
    for argument, converter in rule._converters.items():
        sample = "1" if converter.__class__.__name__ == "IntegerConverter" else "x"
        path = re.sub(rf"<(?:[^:<>]+:)?{re.escape(argument)}>", sample, path)
    return path


def _probe(client, rule_or_path, method: str) -> int | None:
    """Issue a real request and return the HTTP status, tolerating dispatch errors."""
    if client is None:
        return None
    path = _probe_path(rule_or_path) if hasattr(rule_or_path, "_converters") else rule_or_path
    try:
        return client.open(path, method=method).status_code
    except Exception:  # pragma: no cover - defensive: probing must never crash audit
        return None


def _resolve_blueprint(app: Flask, endpoint: str) -> tuple[str | None, bool]:
    """Map an endpoint to its blueprint and whether it is a smorest one."""
    blp_name = endpoint.split(".", 1)[0] if "." in endpoint else None
    blp = app.blueprints.get(blp_name) if blp_name else None
    is_smorest = isinstance(blp, SmorestBlueprint)
    return blp_name, is_smorest


def _doc_chain(view_func, in_spec: bool, suppressed: bool) -> list[str]:
    """Describe which stages of the documentation chain were observed."""
    # _apidoc lives on the @blp.doc wrapper, so inspect the view as registered.
    func = getattr(view_func, "__func__", view_func) if view_func else None
    has_apidoc = bool(getattr(func, "_apidoc", {})) if func is not None else False
    chain = []
    chain.append(
        "view._apidoc present" if has_apidoc else "view._apidoc absent"
    )
    chain.append(
        "flask-smorest Blueprint route" if has_apidoc else "plain Flask route"
    )
    if suppressed:
        chain.append("operation generated then removed by approval suppression")
    else:
        chain.append(
            "operation present in spec.path"
            if in_spec
            else "no operation reached spec.path"
        )
    return chain


def _load_candidate_view(qualified_name: str):
    module_name, _, attr = qualified_name.partition(":")
    module = importlib.import_module(module_name)
    return getattr(module, attr)


def collect_findings(
    app: Flask,
    ledger: ApprovalLedger | None = None,
    *,
    probe: bool = True,
) -> list[Finding]:
    """Reconcile the routing table, the spec, and the approval ledger."""
    ledger = ledger or app.extensions.get("route_forensics", {}).get(
        "ledger", ApprovalLedger()
    )
    api = app.extensions["flask-smorest"]["apis"][""]["ext_obj"]
    spec_paths = api.spec.to_dict()["paths"]
    client = app.test_client() if probe else None
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()

    # 1. Ground truth: every mounted, API-relevant rule.
    for rule in app.url_map.iter_rules():
        if rule.endpoint == "static" or any(
            rule.rule.startswith(f"/{prefix}") for prefix in _DOC_BLUEPRINTS
        ):
            continue
        openapi_path = flaskpath2openapi(rule.rule)
        blp_name, is_smorest = _resolve_blueprint(app, rule.endpoint)
        view_func = app.view_functions.get(rule.endpoint)
        qualified, location = _view_location(view_func)
        path_item = spec_paths.get(openapi_path, {})

        for method in sorted(rule.methods - _NON_OPERATION_METHODS):
            method_l = method.lower()
            in_spec = method_l in path_item
            suppression = ledger.suppression_for(openapi_path, method_l)
            runtime_status = _probe(client, rule, method) if client is not None else None

            if not in_spec and suppression is not None:
                status = INTENTIONAL
            elif not in_spec:
                status = DECLARATION_LOST
            else:
                status = DOCUMENTED

            finding = Finding(
                path=openapi_path,
                method=method_l,
                status=status,
                endpoint=rule.endpoint,
                view_func=qualified,
                view_source=location,
                blueprint=blp_name,
                smorest_blueprint=is_smorest,
                in_url_map=True,
                in_spec=in_spec,
                runtime_status=runtime_status,
                rule=rule.rule,
                doc_chain=_doc_chain(
                    view_func, in_spec, status == INTENTIONAL
                ),
                approval_ticket=suppression.ticket if suppression else None,
                note=suppression.reason if suppression else "",
            )
            findings.append(finding)
            seen.add(finding.key)

    # 2. Declared views that no rule serves: unmounted candidates.
    for candidate in ledger.candidates:
        if candidate.key in seen:
            continue
        view_func = _load_candidate_view(candidate.qualified_name)
        qualified, location = _view_location(view_func)
        runtime_status = (
            _probe(client, candidate.expected_path, candidate.method.upper())
            if client is not None
            else None
        )
        findings.append(
            Finding(
                path=candidate.expected_path,
                method=candidate.method.lower(),
                status=UNMOUNTED,
                endpoint=None,
                view_func=qualified,
                view_source=location,
                blueprint=None,
                smorest_blueprint=True,
                in_url_map=False,
                in_spec=False,
                runtime_status=runtime_status,
                rule=None,
                doc_chain=[
                    "view._apidoc present",
                    "never registered on any blueprint (no add_url_rule)",
                    "no operation reached spec.path",
                ],
                approval_ticket=None,
                note=candidate.reason,
            )
        )

    findings.sort(key=lambda item: (item.path, item.method))
    return findings


def build_lookup_index(findings: list[Finding]) -> dict[tuple[str, str], Finding]:
    """Index rows by (openapi path, method) so a prefix+method resolves a route."""
    return {finding.key: finding for finding in findings}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.status] = counts.get(finding.status, 0) + 1
    return dict(sorted(counts.items()))


def render_table(findings: list[Finding]) -> str:
    """Render a fixed-width, prefix/method -> route comparison table."""
    columns = (
        ("PREFIX/METHOD", lambda f: f"{f.path} {f.method.upper()}"),
        ("STATUS", lambda f: f.status),
        ("ROUTE RULE", lambda f: f.rule or "-"),
        ("ENDPOINT", lambda f: f.endpoint or "-"),
        ("SPEC", lambda f: "yes" if f.in_spec else "no"),
        ("CALL", lambda f: "-" if f.runtime_status is None else str(f.runtime_status)),
        ("TICKET", lambda f: f.approval_ticket or "-"),
    )
    rows = [[getter(finding) for _, getter in columns] for finding in findings]
    widths = [
        max(len(headers[idx]) for headers in rows + [[c[0] for c in columns]])
        for idx in range(len(columns))
    ]
    header = "  ".join(columns[i][0].ljust(widths[i]) for i in range(len(columns)))
    lines = [header, "  ".join("-" * w for w in widths)]
    for row in rows:
        lines.append("  ".join(row[i].ljust(widths[i]) for i in range(len(columns))))
    return "\n".join(lines)


def render_report(findings: list[Finding]) -> str:
    """Render the table plus a per-verdict explanation block."""
    parts = [render_table(findings), "", "Verdicts:"]
    for status in (DOCUMENTED, INTENTIONAL, DECLARATION_LOST, UNMOUNTED):
        rows = [f for f in findings if f.status == status]
        parts.append(f"\n[{status}] {len(rows)} row(s)")
        parts.append(f"  {VERDICT_EXPLANATION[status]}")
        for finding in rows:
            parts.append(
                f"  - {finding.path} {finding.method.upper()} "
                f"(endpoint={finding.endpoint or '-'}, "
                f"call={finding.runtime_status}, source={finding.view_source or '-'})"
            )
            if finding.approval_ticket:
                parts.append(f"      approval: {finding.approval_ticket} {finding.note}")
    parts.append("")
    parts.append(f"Summary: {json.dumps(summarize(findings), sort_keys=True)}")
    return "\n".join(parts)
