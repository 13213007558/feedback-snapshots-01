# Gateway coexistence rehearsal

Two fictional service teams publish into **one** gateway document. This
rehearsal uses real requests through `openapi-core`'s request unmarshaller to
answer three things before go-live:

1. Which **operation** actually serves a URL (literal key, template key, or a
   path key whose partial server shifts the effective URL).
2. Which **security requirement** is actually evaluated (and whether a gate
   can pass without any credential).
3. Which existing approvals must be **re-reviewed** when the spec changes.

Hosts are RFC 2606 reserved domains (`*.example.com`); all service and
operation names are invented. Baseline: `openapi-core 0.23.1`, Python 3.12,
repo `b945ac7`.

## Rerun

```sh
cd rehearsal
python3 run_rehearsal.py            # table; exit 1 if observed != recorded
python3 run_rehearsal.py --json     # evidence.json shape, for diffing
```

`run_rehearsal.py` pins the recorded expectation per case and fails on drift,
so it doubles as a regression check against future `openapi-core` changes.

## What actually decided the match

Resolution order in `APICallPathFinder` (`openapi_core/templating/paths/finders.py`):

1. **Path key.** A literal key yields immediately only if the request URL ends
   with it. Otherwise every template key that `re.search`es the URL is collected
   and sorted by variable count (fewer = more concrete). A literal key that
   matches but whose server gate fails does **not** fall back to a template key
   (`yield` is already committed).
2. **Method.** The first candidate path key without that method is skipped; the
   search continues to later candidates. This is why `POST /ledger-entries/current`
   can land on the template key.
3. **Server gate.** `servers` resolves as path-level, else operation-level, else
   spec-level, else `/`. **Path-level silently overrides operation-level**, which
   is the reverse of the OpenAPI spec. A candidate passes only if its server URL
   equals the request's URL prefix.
4. **Security.** `operation.security` if present, else spec `security`, else
   public. It is an **OR-list, first satisfied alternative wins**; one passing
   alternative is enough. A requirement naming a scheme absent from
   `components.securitySchemes` is silently treated as satisfied with value `null`.

## Requests and results

All URLs are `https://gateway.example.com` unless the table shows a full URL.
`effective` is the value `openapi-core` put in `result.security`.

| ID | Request | Operation | Declared requ. | Effective | Verdict |
|----|---------|-----------|----------------|-----------|---------|
| A1 | GET `/alpha/v1/tariff-quotes/42` | `alpha.getTariffQuote` | alpha_key | `null` | REJECTED (no credential) |
| A2 | GET `/alpha/v1/tariff-quotes/42` | `alpha.getTariffQuote` | alpha_key | `{"alpha_key":"alpha"}` | ACCEPTED |
| A3 | GET same URL, beta credential | `alpha.getTariffQuote` | alpha_key | `null` | REJECTED — beta key useless here |
| B1 | GET `/ledger-entries/current` | `ledger.getCurrentEntry` | ledger_read | `{"ledger_read":"read"}` | ACCEPTED |
| B2 | POST `/ledger-entries/current` | `ledger.postEntry` | ledger_write | `{"ledger_write":"write"}` | ACCEPTED via template key |
| B3 | PUT `/ledger-entries/current` | — | — | `null` | NO OPERATION (OperationNotFound) |
| C1 | GET `/settlements/current` | — | — | `null` | NO OPERATION (ServerNotFound) |
| C2 | GET `/beta/v2/settlements/current` | `beta.getSettlementCurrent` | beta_key | `{"beta_key":"beta"}` | ACCEPTED |
| C3 | GET `/alpha/v1/settlements/42` | `alpha.getSettlement` | alpha_key | `{"alpha_key":"alpha"}` | ACCEPTED |
| D1 | GET `/quota-buckets/7` + query | `quota.getBucket` | quota_read **or** quota_admin_bearer | `{"quota_read":"q"}` | ACCEPTED (1st alt) |
| D2 | GET `/quota-buckets/7` + Bearer | `quota.getBucket` | same OR-list | `{"quota_admin_bearer":"tok"}` | ACCEPTED (2nd alt) |
| D3 | GET both credentials | `quota.getBucket` | same OR-list | `{"quota_read":"q"}` | ACCEPTED (1st alt wins) |
| D4 | GET no credentials | `quota.getBucket` | same OR-list | `null` | REJECTED |
| F1 | POST `/quota-buckets/7` | `quota.resetBucket` | `[]` (public) | `{}` | ACCEPTED, no credentials |
| E1 | GET `/reconciliation-runs/9` | `recon.getRun` | recon_reader | `null` | REJECTED (scheme exists) |
| E2 | GET `/audit-trails/123` | `audit.getTrail` | audit_reader | `{"audit_reader":null}` | ACCEPTED — dangling scheme! |
| G1 | GET `/escalation-queue/1` | — | — | `null` | NO OPERATION (ServerNotFound) |
| G2 | GET `https://path.example.com/escalation-queue/1` | `queue.getEscalation` | queue_key | `{"queue_key":"q"}` | ACCEPTED on path-level server |

Observed outcomes that matter for the gateway:

- **A** — one URL, two plausible homes. `/alpha/v1/tariff-quotes/42` matches both
  `alpha`'s literal-embedded key (spec server `/`) and `beta`'s template key
  (server `/alpha/v1`). `alpha` wins because its literal key ends the URL
  immediately. The beta key is never consulted.
- **B** — `/ledger-entries/current` GET hits the literal key with zero path
  variables; POST has no literal method and falls through to the template key with
  `entry_id=current`. Same URL, different path variables per method.
- **C** — `/settlements/current` prefers the literal key, then its server gate
  (beta/v2) fails and there is no fallback, so the request 404s even though
  `/settlements/{settlement_id}` under alpha/v1 would match. Only a URL carrying
  the right server prefix reaches either operation.
- **D/F** — security is an OR-list, not an AND. Any one satisfied alternative
  admits the request; `security: []` admits with no credential at all.
- **E** — a typo'd scheme name is accepted by the linter *and* by runtime, and
  reports as authenticated with a `null` value.
- **G** — path-level `servers` wins over operation-level; the op-level server is
  never tried.

## Approval decision table

Use the effective match, not the spec's apparent intent. An approval covers a
specific `(operationId, declared requirement)`. Re-review is required when any of
these change.

| Situation | Approval status |
|-----------|-----------------|
| Operation and declared requirement unchanged, only credentials differ (A2 vs D1/D2) | **No re-review** — same gate, alternative satisfied |
| Same URL now resolves to a different `operationId` (A, C, G) | **Re-review** — different team's gate applies |
| Method changes the landing path key / path variables (B1 vs B2) | **Re-review** per method |
| `security` OR-list edited, even if the request still passes (D) | **Re-review** — admitted set may widen |
| `security: []` added or removed (F1) | **Re-review** — public vs gated flips |
| New requirement names a nonexistent scheme (E2) | **Re-review immediately** — silently open |
| Path-level `servers` added/changed (G) | **Re-review** — can shadow the operation server |
| Request that previously matched now returns ServerNotFound (C1, G1) | **Re-review** — availability regression |
| Only response descriptions/examples change | **No re-review** |

## Uncertainty ledger

Things this rehearsal does **not** settle, stated so reviewers don't over-read it:

- **Spec validation is opt-in.** `run_rehearsal.py` calls `V30RequestUnmarshaller`
  directly; it does not run the spec linter. The gateway app (`OpenAPI(...)`)
  only validates when `config.spec_validator_cls` is set. E2's dangling scheme
  passes a standalone `openapi_spec_validator` check too, so linting alone will
  not catch it.
- **Server matching compares URL prefix strings**, not normalized origins. A
  trailing-slash difference is retried once by the finder; other normalizations
  (case, default port, percent-encoding) are not exercised here.
- **Only `apiKey` and `http` schemes were exercised.** `oauth2`/`openIdConnect`
  use `UnsupportedProvider`, which warns and returns `None` — treat those
  operations as *unverified*, not approved.
- **Ordering within `paths` is not load-bearing for literals** (literal keys yield
  on match), but it *is* the tiebreak for equal-variable-count templates; the two
  templates here never tie.
- **Path-item `parameters` overriding operation `parameters`** is not re-checked;
  only the security and path/server behavior above is pinned.
