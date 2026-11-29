# Partner portal: revocable write permission under a cached CORS preflight

This demo shows a usable convention between **Rack::Cors** and the
**application entry point** so operations can revoke one sensitive write
permission quickly, even when the browser holds a long-lived cached preflight.

## The problem

A preflight response can carry `Access-Control-Max-Age` (here 24 h). While that
entry is fresh, the browser skips the preflight and sends the actual request
directly. Nothing on the server can invalidate a preflight the browser has
already cached, so CORS configuration alone cannot be the enforcement point for
sensitive actions.

## The convention: one shared, mutable grant registry

`CorsGrantRegistry` (`cors_grant_registry.rb`) is the single source of truth,
keyed by `[origin, action]`. Both layers close over the **same instance**:

- **Rack::Cors** (`app.rb`) uses a dynamic `origins { |source, env| ... }`
  block that asks the registry whether the origin currently holds the write
  grant. A *fresh* preflight therefore reflects revocation immediately. This
  layer only decides which CORS headers the browser sees — it never authorizes.
- **The entry-point guard** `WriteGrantGuard` runs inside the middleware stack
  and consults the same registry on every real `POST /api/orders`. This is the
  actual security boundary: it returns `403` regardless of any cached
  preflight, and it also protects non-browser clients that ignore CORS.
- The public read rule (`origins '*'` on `/api/catalog/*`) is a separate
  `allow` block and never consults the write registry, so public preflights are
  unaffected by a write revocation.

## Browser state simulation

`BrowserSession` in `run_demo.rb` models the relevant Fetch/CORS behavior over
an in-process `Rack::MockRequest` (no TCP port is bound):

- an approved preflight with `Max-Age` is stored in a per-key preflight cache;
- while fresh, later calls reuse it and send no new preflight;
- a response without a matching `Access-Control-Allow-Origin` is reported as
  `cors-blocked`, i.e. invisible to page script.

## Scenario and verification

Run from the repository root:

```sh
sh .feedback/ruby-env.sh ruby demo/partner_portal/run_demo.rb
```

The script:

1. Registers the partner origin with a 24 h preflight, performs the write
   (201, CORS `hit`), and saves the approved preflight to
   `output/approved_preflight.json`.
2. Confirms the public catalog read works for an arbitrary origin.
3. Calls `registry.revoke(partner_origin, 'orders:create')`.
4. Shows a **fresh** preflight now returns 200 with **no** CORS headers.
5. Reuses the saved browser state (cached preflight still fresh): the browser
   skips the preflight, the real request reaches the entry guard, which answers
   `403`; with no `Access-Control-Allow-Origin` the response is
   `cors-blocked` (`x-rack-cors: miss; no-path`). The write counter does not
   move.
6. Shows the still-registered sibling origin keeps its full write access (201,
   CORS `hit`), and the public read surface stays open (`*`).

The run asserts and prints:

- **business write count = 2** — the originally approved write plus the
  sibling's write; the revoked write is rejected;
- **response classes** — `delivered-to-page` vs `cors-blocked`, backed by the
  `x-rack-cors` debug header (`hit` / `miss; no-path`);
- **sibling origin** — a second, still-legal origin remains fully allowed,
  proving revocation is scoped to one origin/action pair.

Artifacts:

- `output/approved_preflight.json` — the locally saved approved preflight;
- `output/report.json` — full per-phase results and the traffic log.
