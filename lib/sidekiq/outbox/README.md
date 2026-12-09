# Sidekiq::Outbox — transactional, cutover-safe job enqueueing

A transactional outbox for Sidekiq. Job payloads are persisted in the
application database **inside the same transaction** as the business change,
and a separate relay delivers them to Redis idempotently. This replaces the
`after_commit`-callback push in `Sidekiq::TransactionAwareClient`, which can
drop jobs when Redis is unreachable at commit time (notably during a Redis
cutover at the tail of a long transaction).

## Install (Rails)

```ruby
# config/initializers/sidekiq_outbox.rb
require "sidekiq/outbox"
Sidekiq::Outbox.enable!
```

Generate and run the migration:

```sh
bin/rails generate sidekiq:outbox:install
bin/rails db:migrate
```

Non-Rails apps can call `Sidekiq::Outbox::Schema.create` directly.

## Run a relay

```sh
bin/outbox_relay --require config/environment --interval 1
# during a cutover, one per endpoint:
OLD_URL=redis://old:6379 bin/outbox_relay --target old
NEW_URL=redis://new:6379 bin/outbox_relay --target new
```

## How the guarantees hold

- **Atomicity** — `perform_async` becomes one local INSERT in the caller's
  transaction. Commit makes the job visible; rollback removes it. No Redis I/O
  happens on the request path, so healthy transactions never fail and the added
  P99 latency is a single local INSERT (measured 0–1 ms; budget 40 ms).
- **No loss on outage** — the relay health-gates each endpoint. Rows for an
  unreachable target stay `pending` with exponential backoff rather than being
  dropped; `FAILED` rows after max attempts remain visible and are re-queueable.
- **No duplicates** — delivery runs a Lua script that atomically claims a
  per-JID dedupe key (`SET NX EX`) and enqueues. A crash between the Redis push
  and the database status update is safe to retry.
- **Cutover routing** — rows may pin a named endpoint (`old`/`new`). The relay
  resolves each row's target independently, so both Redis instances can stay
  live and every committed JID lands in exactly one of them. `Cutover#locate`
  reports where.

## Files

| File | Responsibility |
| --- | --- |
| `client.rb` | `OutboxClient` — `client_class` that writes outbox rows |
| `entry.rb` | AR model, lease-based claiming, status transitions |
| `schema.rb` | PostgreSQL / MySQL / SQLite DDL |
| `redis_pusher.rb` | Idempotent Lua delivery per JID |
| `endpoint_registry.rb` | Named Redis pools and active-target switching |
| `relay.rb` | Polling delivery loop with health gating and backoff |
| `cutover.rb` | Cutover orchestration and JID location lookup |

See `examples/outbox/cutover_runbook.md` for the full migration procedure and
`examples/outbox/lab_cutover_demo.rb` for a runnable dual-Redis demonstration.
