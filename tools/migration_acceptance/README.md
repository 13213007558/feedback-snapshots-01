# Migration acceptance

Repeatable acceptance for the tool upgrade: the validator still accepts
legacy OpenAPI 2.0/3.0 documents, it also understands the newer 3.1/3.2
declarations, and every prior release approval is re-checked instead of
silently inherited.

## What is reconciled

1. **Version discovery.** `get_spec_version` (used by auto-detect) is
compiled against the legacy `openapi_spec_validator_proxy`. Any input
where the two disagree is a discovery divergence.
2. **Validation semantics actually adopted.** Each entry records the
validator class, its declared version, the value validator it really
uses, and the meta-schema id. This is the fingerprint a prior approval
must match.
3. **Release approval.** A remembered PASS is carried over only when the
same fixture, entry, input version, semantics fingerprint, and verified
constraint all still hold. Otherwise it lapses with a specific status.

## Documents

| Fixture | Intent | Constraint |
| --- | --- | --- |
| `nullable_legacy_3_0.yaml` | 3.0 nullable field accepts `null` | `null-accepted` |
| `nullable_modern_3_1.yaml` | 3.1 `type: [string, null]` accepts `null` | `null-accepted` |
| `nullable_legacy_3_1_header_only.yaml` | Same 3.0 body with only the header bumped; exposes a stale approval | `null-accepted` |
| `query_operation_3_2.yaml` | 3.2 `query` operation is first-class | `query-operation-supported` |
| `legacy_swagger_2_0.yaml` | Legacy 2.0 document still validates | `document-valid` |

The two nullable documents express the same intent through different
syntax; the 3.2 `query` document is a normal case only the new
declaration can express.

## Entries

`detect` (auto discovery), explicit `2.0`, `3.0`, `3.1`, `3.2`, and
`alias` (`OpenAPIV3SpecValidator`, which tracks the latest v3).

## Constraint evidence

A document-level PASS is not evidence that the intent was enforced: a
validator can accept a document while silently dropping the constraint
(for example, a 3.0 `nullable: true` under 3.1 semantics). The harness
therefore probes the adopted value validator directly:

- `null-accepted`: the adopted value validator must accept a `null`
instance for the field.
- `query-operation-supported`: the adopted spec validator must traverse
the `query` member and report the unresolved path parameter (proving it
was visited as an operation).
- `document-valid`: the document verdict is itself the constraint.

When the adopted validator cannot even express the schema (for example a
`type` array under 3.0 semantics), the probe reports `incompatible`,
which never counts as verified.

## Approval statuses

- `CARRIED`: same constraint re-proved at the same entry and fingerprint.
- `REVERIFIED-CARRIED`: prior document-verdict approval now backed by a
direct constraint probe at the same entry.
- `LAPSED-CONSTRAINT`: a document PASS exists, but the constraint is no
longer enforced under the adopted semantics.
- `LAPSED-ENTRY`: the entry adopts different semantics than when approved
(for example, the `alias` moved from 3.1 to 3.2).
- `LAPSED-VERSION`: the fixture header changed.
- `LAPSED-VERDICT`: the document verdict flipped.
- `LAPSED-MISSING`: the approved case no longer exists.

## Running

```sh
python -m tools.migration_acceptance.run            # tables + summary
python -m tools.migration_acceptance.run --json     # full report
python -m tools.migration_acceptance.run --check     # compare to golden
python -m tools.migration_acceptance.run --release-gate
```

`--release-gate` exits non-zero while any approval is lapsed. To accept a
new baseline after an intentional behavior change, regenerate with
`--write` and update `approvals.json` in the same change.
