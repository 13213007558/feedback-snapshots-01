# Referrer-Policy attribution report

## Scope

This fixture runs two fictional Rack applications in-process through
`SecureHeaders::Middleware`. It records, for each hop, the response produced by the
application and the response after middleware processing. It is evidence about local
HTTP-shaped responses only; it is not evidence about a real browser's referrer behavior.

Paths:

- `PATH-A`: relay step 1 uses named override `relay_private`; step 2 uses the default.
- `PATH-B`: relay step 1 uses the default; step 2 uses named override `relay_private`.
- `CONTROL`: goes straight from `EDGE-1` to `LANDING-1`; the two relay hops never execute.

All three paths end at the same terminal target, `LANDING-1`.

## Actually confirmable policy and response provenance

Set-by values are `middleware_overwrite` when the middleware replaced an application header,
`middleware_added` when it added one where none existed, and `app` when the two match.

| Path | Hop | Target | Wire policy | App header | Set by | Attribution |
| --- | ---: | --- | --- | --- | --- | --- |
| `PATH-A` | 1 | `RELAY-1` | strict-origin-when-cross-origin | origin-when-cross-origin | middleware_overwrite | default_policy |
| `PATH-A` | 2 | `RELAY-1` | no-referrer | no-referrer-when-downgrade | middleware_overwrite | named_override |
| `PATH-A` | 3 | `LANDING-1` | strict-origin-when-cross-origin | no-referrer-when-downgrade | middleware_overwrite | default_policy |
| `PATH-A` | 4 | `LANDING-1` | same-origin | unsafe-url | middleware_overwrite | named_override |
| `PATH-B` | 1 | `RELAY-1` | strict-origin-when-cross-origin | origin-when-cross-origin | middleware_overwrite | default_policy |
| `PATH-B` | 2 | `RELAY-1` | strict-origin-when-cross-origin | no-referrer-when-downgrade | middleware_overwrite | default_policy |
| `PATH-B` | 3 | `LANDING-1` | no-referrer | no-referrer-when-downgrade | middleware_overwrite | named_override |
| `PATH-B` | 4 | `LANDING-1` | same-origin | unsafe-url | middleware_overwrite | named_override |
| `CONTROL` | 1 | `LANDING-1` | strict-origin-when-cross-origin | origin-when-cross-origin | middleware_overwrite | default_policy |
| `CONTROL` | 4 | `LANDING-1` | same-origin | unsafe-url | middleware_overwrite | named_override |

Confirmable from the recorded responses:

- 5 executed hops carried the global default policy.
- 5 executed hops carried a named override.
- Every executed hop's wire header overwrites an application-supplied header, so the
  response provenance is `middleware_overwrite`; the app did not supply the final value.
- `CONTROL` has 2 planned relay hops with no response and no attributable policy.

`config_basis` comes from fixture instrumentation, because an HTTP header value alone cannot
distinguish "default" from "named override." The fixture knows which per-request override it
invoked; a responder reading only HTTP headers does not.

## Missing intermediate evidence

`CONTROL` records hops 2 and 3 as `executed: false`, with null application and middleware
responses and `attribution: unattributable`. No global default is assumed for those hops.
Absence of a response is recorded as absence, not backfilled.

## False-attribution checks

`check.rb` rejects these mutations:

- Copying `LANDING-1`'s middleware header into earlier hops: `final_header_copied` and
  `middleware_policy_mismatch`.
- Filling a missing relay record with the global default: `missing_hop_executed`,
  `missing_hop_has_response`, and `missing_global_default_injected`.
- Replacing a named override with the default: `named_override_replaced_with_default` and
  `middleware_policy_mismatch`.

## Not decidable from this local HTTP evidence

- Whether a browser sends a `Referer` header at all, and what value it sends.
- Whether a `Referrer-Policy` on a redirect response governs the redirected request, the next
  navigation, or both. Redirect handling is browser- and context-dependent.
- Policy precedence when multiple `Referrer-Policy` headers or multiple policy tokens are present.
- Whether the policy affects subresources, preloads, workers, form submissions, or cross-origin
  redirects the way an operator expects.
- Effects of browser cache, redirect cache, service workers, extensions, user settings, HSTS,
  mixed-content rules, TLS state, or user agent bugs.

Do not cite a terminal page's header as proof of an earlier hop's policy. At most it is evidence
for the terminal response that carries it.

## Counts

- Executed hop records: 10
- Missing intermediate hop records: 2
