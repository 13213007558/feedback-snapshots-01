# Cross-field rule read receipt (job 57144)

A local `dry-validation` contract that gives each custom rule its own explicit
field-read grants and records every actual `Values` read as an audit receipt.

## Run the acceptance check

From the repository root, with the locked local Ruby environment:

```sh
sh .feedback/ruby-env.sh ruby examples/field_read_receipts/run_receipts.rb
```

The script is dependency-free beyond `dry-validation` and exits non-zero if any
checkpoint fails. It prints the rule entry/skip trail and the per-read receipt
(method, spec, normalized path, transformed value, decision, call site).

An RSpec regression suite for the mechanism lives at
`spec/integration/contract/field_read_receipt_spec.rb`.

## Files

- `ticket_contract.rb` — `FieldReadReceipts::TicketContract`: a ticket contract
  with schema defaults (`priority`, `channel`), array items (`tags`,
  `attachments`), and two custom rules.
- `run_receipts.rb` — drives the five-step scenario and asserts every
  checkpoint (87 checks).

## Mechanism

- `rule(:ticket_type, reads: [ ...paths... ]) do ... end` declares the rule's
  **dependency keys** (positional, unchanged) and its separate **read grants**
  (`reads:`). The dependency keys keep their original role: `Contract#call`
  skips a rule when the schema reports an error on them.
- Each rule evaluation builds a fresh `Dry::Validation::ReadGate` from that
  rule's own grants and hands the evaluator a `Values` view mediated by the
  gate (`Dry::Validation::values.rb`). All read entry points are mediated:
  `Values#[]` (symbol, dot-string, array/hash path and positional `dig`-style
  args), `Values#key?`, and hash-read forwarding (`dig`, `fetch`,
  `fetch_values` via `method_missing`).
- Every read produces a `Dry::Validation::ReadEvent` on the per-call
  `Dry::Validation::ReadLedger`, exposed as `Result#read_ledger`. Rule
  entered/skipped events record entry counts and dependency skips.
- A read outside the rule's grants raises
  `Dry::Validation::ReadDeniedError`, carrying the exact rejected event (rule
  index, access method, spec, resolved path, grant snapshot and `file:line`
  call site) and the call ledger.
- Grants are per-rule and per-evaluation; nothing is stored on the contract
  class or shared across calls. A rule without `reads:` runs in audit-only
  mode, so existing contracts, schema transformation, missing values and
  ordinary `key.failure` errors keep their behavior.

## Scenario sequence asserted by `run_receipts.rb`

1. **Reasonable billing input** — rule 1 (`route_by_type`) reads only granted
   paths; the receipt shows defaults (`priority="normal"`, `channel="web"`),
   params coercion (`sla_hours: "24"` → `24`) and the nested
   `billing.contact` read. Rule 2 (`same_name_routes`) reads `agent.name` via
   an array path spec (allowed) and then `metadata.name` — the same leaf name
   at a different path — via forwarded `dig` (denied at
   `ticket_contract.rb:120`).
2. **Invalid `ticket_type`** — the schema rejects `urgent`; rule 1 is recorded
   as `:skipped` with reason `:schema_error` and has zero entries/reads; the
   denial is still attributed to rule 2.
3. **Re-validation on the security branch** — a fresh ledger and per-rule read
   sequence show rule 1's dot-string `security.clearance` read with
   `"L2"`, while rule 2 is again denied at `metadata.name` using only its own
   `[[:agent, :name]]` grant.
4. **Legacy behavior** — a grant-free contract verifies coercion, defaults,
   missing/short values, ordinary rule errors and indexed `Rule#each` errors
   plus schema-invalid item skipping.
5. **No-borrow probe** — a two-rule contract grants `shared.name` only to rule
   1; rule 2's attempt to read that path is denied on two consecutive calls,
   proving a later rule/call cannot reuse the previous rule's permission.
