# T013 — ActiveJob 参数版本滚动切换（GoodJob）

Reference black-box scene for question `feedback-20261210-system-storage-400-T013`.
It reproduces the rollover described in the prompt with **two independent
PostgreSQL databases** (`LAB_OLD_HOST` / `LAB_NEW_HOST`), **four Linux-lab
client containers** (`--peers 4`) and continuous producers/workers, then verifies
every acceptance clause from the persisted artifacts, the database rows and
the peer reports.

## What the scene proves

- A business archive-export service has two parameter generations for the same
  business request numbers (`ARCH-0001..ARCH-0020`):
  - `archive-params/legacy-v1` — old envelope `arguments.archive.{req,fmt,data,tags}`.
  - `archive-params/new-v2` — new envelope `arguments.archive_params.{requestNumber,profile,bundle,labels,schema}`.
- GoodJob's new versioned-parameter boundary
  (`GoodJob::ParameterFormat`, wired into `GoodJob::Job#active_job_data`)
  decodes each stamped generation back to the canonical `perform(request_no, params)`
  arguments, so the produced artifact bytes and SHA-256 digests match the
  deterministic originals for **both** generations in **both** databases.
- Same-number requests never cross generations: the old database/old worker
  only registers the legacy decoder; the new database holds the pre-seeded new
  batch (`NEW-BATCH-*`) plus a legacy migration batch (`MIG-LEGACY-*`) read by
  the rolled-forward worker. A legacy-only worker picking new-format
  `CROSS-*` rows rejects them with
  `GoodJob::Job::UnsupportedParameterFormatError` instead of binding default
  arguments or reusing the legacy artifact.
- Unprocessable formats (unknown marker `archive-params/future-v9`,
  non-Array `arguments`, a decoder contract failure, a wrong-generation marker)
  get a **deterministic rejection**: the job row finishes with the dedicated
  error class, exactly one execution and no artifact.
- A smooth reload (worker registering both decoders) drains the `cross2`
  same-number pairs with zero failures and matching digests.
- Healthy enqueue P95 for the stamped new-version path stays within **1.25×**
  of the unstamped standard ActiveJob enqueue P95, measured with alternating
  rounds under concurrent load (`peer-3` / `benchmark.ratio_p95`).

## Running it

From the job workspace on the macOS host (the lab worker provisions fresh
old/new Postgres containers per request):

```bash
# Fast single-container smoke against LAB_OLD (one DB, two generations + rejection)
python3 .lab/lab.py --seconds 150 -- \
  bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb smoke'

# Full two-database, four-peer acceptance scene
python3 .lab/lab.py --peers 4 --seconds 220 -- \
  bash -lc 'ruby /work/scenarios/t013_parameter_rollover/run_scene.rb'
```

Peer roles (selected by `LAB_PEER`):

| Peer | Role | Database | Responsibility |
| --- | --- | --- | --- |
| 0 | `old` | OLD | schema, legacy pair seed + reject rows, continuous legacy producer, legacy-only worker, then cross-DB aggregation and `report.json` |
| 1 | `new` | NEW | schema, new pair + pre-seeded new batch + legacy migration batch, continuous new producer, dual-decoder worker |
| 2 | `reload` | NEW | reject2 probes, same-number cross-generation old-worker rejection, reloaded dual-decoder `cross2` phase |
| 3 | `bench` | NEW | alternating standard-vs-versioned enqueue P95 benchmark + correctness pair |

All coordination and evidence live under `run/<LAB_EXPERIMENT>/` (git-ignored):

- `results/peer-0..3.json` — per-role counters, worker errors and benchmark stats.
- `report.json` / `REPORT.md` — the aggregator's per-clause checks and final verdict
  (peer 0 exits `0` only when every check is `met`).
- `artifacts/<old|new>/<request_no>__<generation>.bin` — actual downloaded artifacts.
- `events.jsonl` — append-only cross-peer event trace.
- `markers/schema-old.ready`, `markers/schema-new.ready` — one-shot schema ownership.

## Library surface added by this change

- `GoodJob::ParameterFormat` (`lib/good_job/parameter_format.rb`): registry of
  versioned payload decoders, marker stamping and strict resolution. Standard
  unstamped ActiveJob envelopes take a constant-time validation path with no
  extra queries; the enqueue path is untouched.
- `GoodJob::Job::UnsupportedParameterFormatError` (subclass of
  `GoodJob::Job::ActiveJobDeserializationError`): the deterministic rejection
  boundary, already covered by the Dashboard controller's deserialization
  rescue.
- `GoodJob::Job#active_job_data` resolves the payload through the layer before
  both `ActiveJob::Base.execute` (worker execution) and `Job#active_job`
  (Dashboard/retry), while the persisted `serialized_params` stays byte-for-byte
  the original generation envelope.

Standalone codec checks (no database needed) run on the host with the vendored
gems:

```bash
GEM_HOME=.venv/gems /opt/homebrew/opt/ruby@3.3/bin/ruby \
  scenarios/t013_parameter_rollover/check_parameter_format.rb
```

## Latest result

The final four-peer run `fs17952cea32624aee` exited `0` with `report.json`
`passed: true` and all 9 checks met (P95 ratio 1.0769). The curated verdict is
in `evidence/FINAL-REPORT.md`, the machine-readable bundle in
`evidence/fs17952cea32624aee/`, and the full narrative + counts in
`EVIDENCE.md`.

RSpec coverage:

- `spec/lib/good_job/parameter_format_spec.rb`
- `spec/app/models/good_job/job_parameter_format_spec.rb`
