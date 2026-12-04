# Route / Documentation Forensics

Local, dependency-free toolkit that reconciles the **live Flask routing
table** against the **generated OpenAPI document** produced by
`flask-smorest`, and explains why an operation is missing.

## Why start from the routing table

The generated document is the artifact under review, so it cannot be its own
ground truth. The audit therefore walks `app.url_map` first and only then
looks at the spec. Each row is the join of three independent sources:

| Source | Role |
| --- | --- |
| `app.url_map` | Routes Flask actually dispatches (ground truth) |
| `api.spec.to_dict()["paths"]` | Generated OpenAPI document (artifact under review) |
| `ApprovalLedger` (`manifest.py`) | Human approvals + declared-but-unmounted candidates |

## The three ways an operation can be "missing"

1. **Intentional omission (`intentional_omission`)** — the route is mounted and
   answers at runtime, but the operation was removed from the spec after an
   explicit approval (`APPROVED_SUPPRESSIONS`, keyed by path + method + ticket).
   The documentation chain produced the operation; `apply_approved_suppressions`
   deleted it on purpose.
2. **Declaration lost (`declaration_lost`)** — the route is mounted and answers
   at runtime, yet the spec has no operation **and** there is no approval. The
   view never entered the `flask-smorest` chain (no `_apidoc`), typically because
   it was registered through a plain `flask.Blueprint`.
3. **Unmounted (`unmounted`)** — a decorated view exists in source and the
   ledger, but no Flask rule serves it; a real request returns `404`.

A fourth status, `documented`, is the healthy baseline (mounted + callable + in
spec).

## Demo layout

- `demo_views.py` — two blueprints:
  - `catalog_blp` (a `flask_smorest.Blueprint`), mounted on **two** prefixes
    (`/public`, `/internal`), so the same view yields two routes/doc paths;
  - `legacy_blp` (a plain `flask.Blueprint`) whose routes never reach the spec;
  - `draft_view`, a decorated view that is deliberately **never registered**.
- `demo_app.py` — factory that wires both blueprints and applies the approval
  policy to one prefix only.
- `manifest.py` — the approval/suppression ledger and unmounted candidates.
- `audit.py` — the reconciliation engine, runtime probing, and table rendering.
- `cli.py` — local forensics entry point.

## Usage

Run from the repository root with the project virtualenv:

```bash
# Human-readable reconciliation table + per-verdict explanations
python -m route_forensics

# Machine-readable rows (one object per prefix+method)
python -m route_forensics --json

# Resolve a single prefix+method back to the real route and its verdict
python -m route_forensics --lookup "/internal/items/{item_id}:delete"

# Non-zero exit when any gap exists (CI gate)
python -m route_forensics --find
```

The comparison table maps every `prefix + method` back to the concrete Flask
rule, endpoint, view source location, spec presence, a **real** `test_client`
call result, and the approval ticket when relevant.

## Tests

```bash
python -m pytest route_forensics/tests/ -q
```
