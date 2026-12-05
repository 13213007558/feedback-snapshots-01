# Key rotation with generation pins and race-safe backfill

The built-in `rotate:` option keeps a second index column synced by the model
callbacks. The operational rollout still needs a synchronization boundary:
while the backfill runs, the old key generation remains the approved read
channel, and an online write can change a record *after* a batch has read it.
A backfill that computes from its read snapshot and writes unconditionally can
install an index derived from stale field values over the newer record.

`BlindIndex::Rotation` adds that boundary. It is storage-agnostic and ships
with a pausable in-memory record double so the exact race can be rehearsed
without a database.

## Concepts

- **FieldRef** — the verifiable scope of a rotation: `table`, source
  `attribute`, and the primary `bidx_attribute` base name (for example
  `fictional_accounts.contact#contact_bidx`).
- **Generation** — one key generation for that field. Generation `1` uses the
  historical column label (`contact_bidx`); later generations follow the gem
  convention (`contact_bidx_v2`). Keys are either supplied directly or derived
  with `BlindIndex::KeyGenerator` from the master key and the generation-specific
  index attribute, so field and generation are bound into the key.
- **Pin** — an immutable `FieldRef + Generation` binding. Every index
  computation goes through `Pin#compute`, which calls the same
  `BlindIndex.generate_bidx` path used by `BlindIndex::Model` class methods.
  A batch resolves its pin once when the page is read and keeps it for the
  whole batch; a cutover during a pause cannot make the batch mix generations.
- **Revision token** — each record carries a monotonic revision
  (`lock_version` or `updated_at` in a real database). Batch write-backs are
  compare-and-swap on the revision captured at read time.
- **Approved read channels** — the active generation serves the new channel;
  previous generations stay available through the legacy channel for an
  explicit compatibility window and can be closed with
  `Registry#close_legacy_window!`.

## Channels

- Model write channel: `Coordinator#write_field` mutates the field, advances
  the revision and installs the index for `Registry#active_pin` together.
- Batch backfill: `BlindIndex::Rotation::SafeBackfill` reads pages, computes
  with the frozen target pin, and conditionally writes. A CAS conflict is
  recorded as `needs_reread` (with expected/actual revisions); the record is
  re-read and retried under the same batch pin. Exhausted retries are reported.
- Read channels: `Coordinator#read_active` queries the current pin and returns
  only matches whose stored index also agrees with the record's present value;
  `Coordinator#read_legacy` queries a confirmed old-generation slot while its
  window is open and never computes with the new key.

Every batch produces a `BatchReport` (and `BatchReport#manifest` hash) stating
the field, generation id, non-secret `key_ref` fingerprint, read record ids
and revisions, written ids, stale records and retried records. Events are
emitted through `SafeLogger`, which only accepts an allow-list of safe fields
and scrubs 64-hex key material and caller-registered plaintext values. Logs and
reports never contain field plaintext or key bytes.

## Rehearsal (pausable local record double)

The script enacts the required interleaving with two batches of five fictional
records (batch size 3): batch 1 is read and blocked on a `PauseGate`; the
driver cuts generation `1 -> 2` and applies an online update to `acct-02`;
the backfill resumes, loses the CAS race on `acct-02`, retries it from the
fresh value, and the script verifies final indexes, query hits, the retry
manifest and legal legacy reads, then scans the transcript for leaks.

```sh
sh .feedback/ruby-env.sh ruby examples/rotation_rehearsal.rb
```

Expected ending:

```text
LOG HYGIENE  scan=clean lines=132 plaintext_leaks=0 key_leaks=0
REHEARSAL PASSED  checks=30 batches=2 written=5 stale_reread=1 retried=1
```

The regression suite covers the same invariants plus the logger scrubber,
the pause gate threading, the key vector, and a plain class using
`BlindIndex::Model` with a registry-backed key proc:

```sh
sh .feedback/ruby-env.sh ruby -Ilib test/rotation_test.rb
```

It is also picked up by `bundle exec rake test` via `test/**/*_test.rb`.

## Minimal API

```ruby
master_key = BlindIndex.generate_key

field = BlindIndex::Rotation::FieldRef.new(
  table: "accounts", attribute: :email, bidx_attribute: "email_bidx",
  index_options: {algorithm: :pbkdf2_sha256, iterations: 10_000}
)
logger = BlindIndex::Rotation::SafeLogger.new($stdout, redact_values: [])
registry = BlindIndex::Rotation::Registry.new(field, logger: logger)
store = BlindIndex::Rotation::MemoryRecordStore.new
coordinator = BlindIndex::Rotation::Coordinator.new(
  registry: registry, store: store, logger: logger
)

registry.add_generation(id: 1, master_key: master_key)
registry.activate!(1)
coordinator.seed_record("acct-1", "old@example.test", generation_id: 1)

# Provision the new key and run the pinned backfill target.
registry.add_generation(id: 2, master_key: master_key)
registry.activate!(2) # cutover: new writes + new read channel; g1 -> legacy window

result = BlindIndex::Rotation::SafeBackfill.new(
  coordinator: coordinator,
  pin: registry.pin(2),
  batch_size: 1_000,
  logger: logger
).perform

result.reports.each { |report| puts report.summary_line }
coordinator.read_active("new@example.test")
coordinator.read_legacy("old@example.test", generation_id: 1)
```

`BlindIndex::Rotation.build` provides the same wiring in one call for the
local double.

## Mapping to Active Record / Mongoid

The memory store implements the small adapter protocol the coordinator and
backfill depend on: `find_batch(batch_size:, cursor:)`, `snapshot(id)`,
`mutate_field!(id, value)`, `write_index_if_current!` (CAS),
`write_index!`, `index_for`, `find_ids_by_index`.

For a database-backed rollout, implement the same protocol over the model:

- Read each batch with the model's batching API and capture the row's
  `lock_version` (or an `updated_at`/`row_version` token) alongside the field
  value.
- Install the new-generation index with a conditional update, e.g.
  `UPDATE users SET email_bidx_v2 = ? WHERE id = ? AND lock_version = ?`;
  zero affected rows means the record moved and must be re-read/retried.
- Keep the old index column and the old key available for
  `read_legacy` until the compatibility window closes; drop the column only
  after the window and the backfill reports are clean.
- Resolve the write key from the generation registry (or a key provider that
  returns the active generation key) in the `key:` option of
  `blind_index`; `BlindIndex::Rotation.model_key_provider(registry)` returns
  exactly that provider (`key: BlindIndex::Rotation.model_key_provider(registry)`),
  mirroring the plain-model test in `test/rotation_test.rb`.
