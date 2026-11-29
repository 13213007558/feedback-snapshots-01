# Gateway alias audit (Hanami router)

A small, self-contained Rack application that records **which handler finally
handles** three gateway entries when some read-only entries are exposed as
internal aliases and an entry's target can change before authorization.

It uses only the runtime gems in `.feedback` (`rack`, `hanami-router`,
`mustermann`), so it needs no `rspec` and runs with plain Ruby.

## The three entries

| Outer path | Kind | Inner (canonical) destination | Phase A handler / op | Phase B handler / op |
| --- | --- | --- | --- | --- |
| `/reports` | direct | `/reports` | `reports.index` / `read` | unchanged |
| `/internal/reports` | internal alias | `/reports` | `reports.index` / `read` | unchanged |
| `/internal/export` | forwarder (outward `GET`) | `/admin/reports/export` → `/admin/reports/purge` | `reports.export` / `read` | `reports.purge` / `delete` |

- The alias is valid: `/internal/reports` resolves to the **same handler object**
  as `/reports`. The outer alias path is preserved in the request, but the inner,
  canonical path that names the handler is `/reports`.
- `/internal/export` always arrives as `GET /internal/export`. Between phase A and
  phase B the forwarder's target is changed **before approval**. The outer path and
  verb stay identical; the effective handler and its operation form change
  `read → delete`.

## Why it matters

A policy that authorizes on the **outer path + HTTP verb only** (`Policy::PathOnly`)
cannot tell who finally handles an aliased or re-targeted entry, so in phase B it
returns `200` and the destructive `reports.purge` handler runs.

The correct policy (`Policy::EffectiveOperation`) resolves the route first and
authorizes the **effective handler's operation form**. It still allows every
read/alias entry in phase A, but returns `403` in phase B so the purge handler
never runs.

The `Trace` records the handler actually invoked, independent of routing, giving
ground truth for the "who finally handled it" column.

## Run

From the repository root:

```sh
sh .feedback/ruby-env.sh ruby demo/gateway_alias_audit/audit_app.rb
```

This prints the outer→inner alias map, both phases under each policy, and a set of
self-checking assertions (exits non-zero on failure).

### Use it as a Rack app

`GatewayAudit::Gateway#call` conforms to the Rack protocol. `config.ru` mounts the
gateway; pick the policy with an env var (`safe` is the default):

```sh
AUDIT_POLICY=safe      sh .feedback/ruby-env.sh rackup demo/gateway_alias_audit/config.ru
AUDIT_POLICY=path_only sh .feedback/ruby-env.sh rackup demo/gateway_alias_audit/config.ru
```

If local port binding is unavailable, drive the same app in-process:

```ruby
require_relative "demo/gateway_alias_audit/audit_app"

scenario = GatewayAudit::Scenario.new
req = Rack::MockRequest.new(scenario.safe_gateway)
req.get("/internal/reports")          # 200, reports.index:read
scenario.retarget_forwarder!(scenario.reports_purge)
req.get("/internal/export")           # 403, purge handler never runs
```
