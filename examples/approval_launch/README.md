# Approval-policy launch rehearsal

End-to-end drill for the optional `Rackup::Approval` policy added to the real
`Rackup::Server` startup path. It proves that the approval table is bound to
the **final** `config.ru` bytes and to the **actual registered handler**, for
both explicit and default handler selection, without opening a socket or
binding a port.

## Run

Reproducible Ruby 3.3 + the bundled `rack` from `.feedback`:

```sh
sh .feedback/ruby-env.sh ruby examples/approval_launch/approval_rehearsal.rb
```

Or any Ruby with `rack` available:

```sh
ruby examples/approval_launch/approval_rehearsal.rb
```

The accompanying plain-minitest spec (no `minitest-global_expectations`
dependency) asserts the same callback ordering:

```sh
ruby examples/approval_launch/spec_approval_rehearsal.rb
```

Both commands exit non-zero if any callback/order assertion fails; the
rehearsal prints a per-drill ordered trace and ends with `OVERALL: PASS`.

## Fixtures created at runtime (under `$TMPDIR`)

- `configs/config_v1.ru` and `configs/config_v2.ru` — one harmless Rack config
  (`run lambda { |_env| [200, {}, ['…']] }`) with a single appended marker
  comment each (`approval-marker: config-version-v1 …` vs
  `… config-version-v2 ordinary-deployment-replaced`). The two files differ only
  by that appended marker, so their SHA-256 fingerprints differ.
- `release/config.ru` — the final read path the release system launches; it
  starts as a copy of v1 and is overwritten with the v2 bytes during drill 2,
  exactly like an ordinary deployment replacement.
- `handlers/rackup/handler/approved_echo.rb` and
  `handlers/rackup/handler/blocked_echo.rb` — two local handler doubles on a
  temporary `$LOAD_PATH` entry. They self-register as
  `Rackup::Handler::ApprovedEcho` (`:approved_echo`) and
  `Rackup::Handler::BlockedEcho` (`:blocked_echo`), and their `self.run`
  records the real call instead of serving.
- `approval-table.json` — the ops approval table: it pins
  `release/config.ru` to the SHA-256 of the v1 bytes (with `version` label)
  and allows only the registered handler key `approved_echo`.

## Callback recording

One ordered event log is captured per drill from three real seams plus the
policy observer:

- **config execution** — a callback wrapper around `Rack::Builder.parse_file`
  records `config_parse_called` / `config_executed` (the latter only after the
  `.ru` body has been evaluated).
- **handler loading** — a callback wrapper around `Rackup::Handler.get`
  records every resolution (`handler_get`), and each double file records
  `handler_loaded` from its own top-level load callback when the real
  `require` path loads it.
- **real run call** — the selected double's `self.run(app, **options)` records
  `run_called` with the actual `Host`/`Port`/`environment` options handed over
  by `Rackup::Server#start`.
- **approval decisions** — the policy observer records `config_read`,
  `config_allowed`/`config_denied`, `handler_select`,
  `handler_selector_allowed`/`handler_bound`/`handler_denied`.

A `TracePoint` additionally counts native socket
`initialize`/`open`/`bind`/`listen` calls; the count must be zero.

## Scenarios

| # | Drill | Setup | Expected result | Recorded evidence |
|---|-------|-------|-----------------|-------------------|
| 1 | Valid approval | v1 `release/config.ru`; `--approval table.json -s approved_echo` | Starts | `config_allowed` (sha = v1) → `config_executed` → `handler_get approved_echo` → double `handler_loaded` → `handler_bound` (`registered_keys: [:approved_echo], approved: true`) → `run_called approved_echo` with `127.0.0.1:19292` |
| 2 | Ordinary version replacement needs re-review | Overwrite `release/config.ru` with the v2-marked config; same table | Stops at the **config** gate (`Rackup::Approval::Denied`, stage `:config`, exit via the raised error in-process; the `bin/rackup` CLI prints `rackup: approval check failed: …` and exits 1) | `config_read` sha = v2 → `config_denied` naming both digests; no `config_parse_called`/`config_executed`; no handler events; no `run_called` |
| 3 | Default candidate not on the list | v1 config; no `-s`; `RACKUP_HANDLER=blocked_echo`; table allows only `approved_echo` | Stops at the **handler selector** gate | Config passes and executes; `handler_select {selector: blocked_echo, source: default_env}` → `handler_denied`; `Handler.get('blocked_echo')` is never reached, so the unapproved double file is not loaded and its `run` is never called |
| 4 | Policy disabled (backward compatibility) | No `--approval`; `-s blocked_echo` | Starts exactly as before | Config executes; `blocked_echo` loads and `run_called`; zero `:approval` events |
| 5 | Approved default candidate | v1 config; no `-s`; `RACKUP_HANDLER=approved_echo`; same table | Starts through the default-selection gate | `handler_select {selector: approved_echo, source: default_env}` → `handler_selector_allowed` → `handler_bound` (`approved: true`) → `run_called approved_echo` (`127.0.0.1:19295`) |

The same three denial/success outcomes were also verified through the real
shipped executable (`bin/rackup --approval …`) in subprocesses, with the
handler doubles appending load/run records to a log file.

## Security semantics

- The config gate reads and fingerprints the **final** file at launch time and
  runs before `Rack::Builder.parse_file`; reading the file does not execute it.
- The handler selector gate runs before `Handler.get` loads an implementation
  for an explicitly named or environment-default candidate. The subsequent
  `handler_bound` check binds the resolved class to its registry keys / class
  identity, so a spoofed `#name` display string or an env var cannot grant
  permission.
- The feature is opt-in. Without an approval policy, `Rackup::Server` resolves
  and starts handlers through the original code path with no extra checks.

## Files

- `approval_rehearsal.rb` — executable rehearsal, fixture generation, callback
  instrumentation, assertions and report (`ApprovalRehearsal.run!`).
- `spec_approval_rehearsal.rb` — plain-minitest spec wrapping `run!`.
- `../../test/spec_approval.rb` — repository-style spec for `Rackup::Approval`
  and the `Rackup::Server` integration (uses the repo `test/helper.rb`).
