# Release security review

- Baseline input: `examples/release-security-review/inputs/openapi.yaml`
- Overlay input: `examples/release-security-review/inputs/overlay-removed-undetermined.yaml`
- OpenAPI structural validation: PASS
- Release gate verdict: **blocked**
- Inputs without an approved sign-off: `examples/release-security-review/inputs/overlay-removed-undetermined.yaml`

## Operations

| Operation | Decision | Effective security | Basis input | Basis location | Basis signed off | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| `getHealth` | undetermined | `[]` | `examples/release-security-review/inputs/overlay-removed-undetermined.yaml` | `/security (removed); no remaining security claim` | no | blocked |
| | | No operation-level security remains and no root-level requirement exists, so the effective requirement cannot be reliably decided. | | | | |
| `listAccounts` | explicit-schemes | `[{"apiKey": []}]` | `examples/release-security-review/inputs/openapi.yaml` | `/paths/~1accounts/get/security` | yes | approved |
| | | Final operation carries its own security requirement. | | | | |
| `createAccountReport` | undetermined | `[]` | `examples/release-security-review/inputs/overlay-removed-undetermined.yaml` | `/paths/~1accounts~1report/post/security (removed)` | no | blocked |
| | | No operation-level security remains and no root-level requirement exists, so the effective requirement cannot be reliably decided. | | | | |
