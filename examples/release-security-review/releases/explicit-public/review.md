# Release security review

- Baseline input: `examples/release-security-review/inputs/openapi.yaml`
- Overlay input: `examples/release-security-review/inputs/overlay-explicit-public.yaml`
- OpenAPI structural validation: PASS
- Release gate verdict: **needs-review**
- Inputs without an approved sign-off: `examples/release-security-review/inputs/overlay-explicit-public.yaml`

## Operations

| Operation | Decision | Effective security | Basis input | Basis location | Basis signed off | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| `getHealth` | inherited | `[{"bearerAuth": []}]` | `examples/release-security-review/inputs/openapi.yaml` | `/security` | yes | approved |
| | | Operation has no own security; the root-level requirement is inherited. | | | | |
| `listAccounts` | explicit-schemes | `[{"apiKey": []}]` | `examples/release-security-review/inputs/openapi.yaml` | `/paths/~1accounts/get/security` | yes | approved |
| | | Final operation carries its own security requirement. | | | | |
| `createAccountReport` | explicit-public | `[]` | `examples/release-security-review/inputs/overlay-explicit-public.yaml` | `/paths/~1accounts~1report/post/security` | no | needs-review |
| | | Final operation declares security: [], an explicit public override. | | | | |
