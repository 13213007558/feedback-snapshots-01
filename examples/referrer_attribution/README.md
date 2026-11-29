# Offline Referrer-Policy attribution

This fixture answers a narrow incident-response question:

> A redirect chain ends on a page whose `Referrer-Policy` header is known. What can we actually
> attribute to the earlier hops, using only local HTTP-shaped responses?

It runs two fictional Rack applications in-process through `SecureHeaders::Middleware`. It does
not open sockets and does not run a browser.

## Files

- `fixture.rb`: two Rack apps (`portal.alpha.test`, `relay.beta.test`), the named overrides, the
  route plan, and the per-hop probe that captures the application response before middleware.
- `build.rb`: writes `artifacts/timeline.json`, `artifacts/hops.ndjson`, `artifacts/timeline.md`,
  and `artifacts/REPORT.md`.
- `check.rb`: validates the records and runs three tamper tests.
- `run.rb`: builds, validates, and runs the tamper tests in one command.
- `artifacts/`: checked-in example output from a successful run.

## Run

From the repository root:

```sh
ruby -Ilib examples/referrer_attribution/run.rb
```

With the repository test bundle:

```sh
bundle exec ruby -Ilib examples/referrer_attribution/run.rb
```

The command exits non-zero if any record check or tamper test fails. It rewrites `artifacts/`.

## Scenario

Approved public target codes are the only site identifiers allowed in generated records:

| Code | Role |
| --- | --- |
| `EDGE-1` | Portal / first hop |
| `RELAY-1` | Relay hop |
| `LANDING-1` | Shared terminal page |

Approved path codes are `PATH-A`, `PATH-B`, and `CONTROL`.

- `PATH-A`: relay step 1 uses named override `relay_private`; step 2 uses the global default.
- `PATH-B`: relay step 1 uses the global default; step 2 uses named override `relay_private`.
- `CONTROL`: goes directly from `EDGE-1` to `LANDING-1`; the two planned relay hops never execute.
- All three paths end at the same 200 response from `LANDING-1`.

Each application deliberately sets its own `Referrer-Policy` before `SecureHeaders::Middleware`
runs, so the fixture can show that the wire header is produced by the middleware, not by the app.

## Record shape

Every executed hop has separate snapshots:

```json
{
  "app_response": {"status": 302, "headers": {"referrer-policy": "...", "content-type": "text/plain"}, "location_target": "RELAY-1"},
  "middleware_response": {"status": 302, "headers": {"referrer-policy": "...", "content-type": "text/plain"}, "location_target": "RELAY-1"},
  "provenance": {"app_header": "...", "middleware_header": "...", "set_by": "middleware_overwrite"},
  "attribution": "default_policy"
}
```

Records never contain raw URLs, hostnames, cookies, request bodies, or arbitrary headers. The
checker enforces an allowlist for keys and header names, and scans every artifact for URLs and
fictional hostnames.

## Checks

`check.rb` reports violations with stable codes. It fails when:

- a route shape, hop order, or continuity is wrong;
- an app or middleware header does not match the planned per-hop policy;
- a named override is replaced by the default;
- a missing relay hop is marked executed, gains a response, or gains the global default;
- the terminal page's policy is copied onto an earlier hop that should have had another value;
- a record contains an unapproved key, header, URL, or hostname.

Three tamper modes are exercised on every run:

| Tamper | Expected detections |
| --- | --- |
| Copy terminal header to all hops | `final_header_copied`, `middleware_policy_mismatch` |
| Fill missing hop with global default | `missing_hop_executed`, `missing_hop_has_response`, `missing_global_default_injected` |
| Replace named override with default | `named_override_replaced_with_default`, `attribution_mismatch` |

## What the report claims, and what it does not

The report distinguishes:

- `attribution: "default_policy"`: the fixture invoked no named override for that request.
- `attribution: "named_override"`: the fixture invoked a named override for that request.
- `attribution: "unattributable"`: no application or middleware response exists for that planned hop.

`set_by` values are `app`, `middleware_added`, `middleware_overwrite`, `none`, or
`unattributable`. `config_basis` and `attribution` come from fixture instrumentation. An HTTP header value alone
cannot distinguish "the default config produced this" from "a named override happened to produce
the same value"; the fixture knows which per-request call it made, while a responder reading only
headers does not.

The fixture cannot decide browser behavior: whether a `Referer` is sent, whether a redirect
response's policy governs the next navigation, precedence between multiple headers or policy
tokens, caching, service workers, extensions, or user-agent quirks. `REPORT.md` lists these limits
explicitly.

## Add a route

Add a path to `PATHS` in `fixture.rb`, add targets to `SITES` if needed, and add the matching
application branch. Keep records limited to approved target codes; the checker rejects raw URLs
and hostnames.
