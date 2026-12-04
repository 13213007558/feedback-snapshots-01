# Release security review for OpenAPI overlays

This example addresses a gap that ordinary OpenAPI validation cannot close.
A release overlay can change an operation's effective security in two ways
that both produce structurally valid documents:

- set `security: []`, which is an *explicit public* override;
- remove the `security` key, which may leave an operation *inherited* from
  the root requirement or, when the root requirement is also gone, with no
  reliably decidable requirement at all.

`openapi-spec-validator` reports all three resulting documents as valid.
The release review in this directory is a separate gate: it reads the final
effective operation and records, for each operation, what the requirement
actually is, which input document and JSON Pointer decides it, and whether
that input was signed off.

## Inputs

- `inputs/openapi.yaml` — the original definition. It is the only input with
  an `approved` entry in `inputs/sign-offs.json`.
- `inputs/sign-offs.json` — sign-off ledger keyed by workspace-relative input
  path. Overlays are intentionally not signed off.
- `inputs/overlay-*.yaml` — three overlays, one per approval outcome.

## The three release outputs

Each release under `releases/` contains four files:

- `openapi.yaml` — the final document after the overlay is applied;
- `spec-validation.log` — ordinary structural validation result, kept for
  comparison (all three are `OK`);
- `review.json` / `review.md` — the release review report.

| Release | Effective requirement for the changed operation | Structural validation | Gate verdict |
| --- | --- | --- | --- |
| `inherited` | inherits root `bearerAuth` (overlay only edits a summary) | pass | `approved` |
| `explicit-public` | explicit `security: []` decided by an unsigned overlay | pass | `needs-review` |
| `removed-undetermined` | operation and root `security` removed; nothing left to decide access | pass | `blocked` |

Gate verdicts combine the effective decision with provenance:

- `inherited` / `explicit-schemes` whose deciding claim is in the signed-off
  baseline are `approved`;
- any decision whose deciding claim comes from an input without an approved
  sign-off is `needs-review` (a human must confirm the overlay change);
- an operation with no remaining operation-level or root-level claim is
  `undetermined` and `blocked`, because no input supports a safe decision.

## Reproduce

```bash
# Build all three releases and their reports.
.venv/bin/python examples/release-security-review/tooling/build_releases.py

# Run one review directly (exit codes: 0 approved, 3 needs-review, 4 blocked).
.venv/bin/python examples/release-security-review/tooling/review.py \
  examples/release-security-review/inputs/openapi.yaml \
  examples/release-security-review/inputs/overlay-explicit-public.yaml \
  examples/release-security-review/inputs/sign-offs.json \
  --workspace "$PWD"
```

The overlay applier in `tooling/overlay.py` is a deliberately minimal
OpenAPI Overlay 1.0.0 implementation covering the dotted-JSONPath `update`
and `remove` actions used here, and it emits an action trace that the review
uses to cite the exact location of every overlay-driven claim.

## Tests

`tests/integration/release_review/test_release_security_review.py` locks the
three outcomes and asserts that every final document stays structurally
valid even when the release gate does not approve it.
