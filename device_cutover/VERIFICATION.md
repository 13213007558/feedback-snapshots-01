# Verification notes — FB-20261209-SS-T01

## What the drill proves

`python -m device_cutover.scenario` (full profile, `bin/device_cutover_drill`
with `--peers 3`) runs three writer processes against two independent Redis 7.4
instances and checks, with terminal output:

* `A1` a short field (`ghost`, 1.5 s lease) disappears at its deadline;
* `A2` the pre-expiry snapshot copy group replayed **across the expiry
  instant** on both sides is fenced (`stale-skip`/`duplicate`), with the exact
  request lines printed as `[COPY-GROUP] ...`;
* `A3` the expired field never resurrects after the copy group and the version
  tombstone stays at the accepted version on both instances;
* `A4` a genuinely new registration after expiry (`reborn`) is accepted as a
  new version with a fresh absolute deadline on both sides;
* `B1` `fresh` is updated before its old deadline and extended; after the old
  deadline passes it still exists with the **last accepted** `HPEXPIREAT`
  timestamp on both sides;
* `B2` `neighbor` expires on its own deadline; `B3` the `fresh` deadline is
  untouched; `B4` the long-lived `long-stable` field stays persistent;
* `C1` reversed delivery (version 11 `set` applied before version 10 `delete`)
  cannot erase newer state; `C2` stale replay rounds after each switch are
  fenced;
* `S1/S4` OLD→NEW cutover and NEW→OLD rollback both publish generation `2/3`,
  fence the outgoing side, clear the incoming fence and finish with
  error-free version-fenced drains while all three writers keep running;
* `S2/S5/S6` writes accepted on each authority tenure replicate to the other
  side and survive the reverse switch;
* `D1` the added version-metadata hash for 10,000 fields is well under the
  8 MiB/10k gate (measured with `MEMORY USAGE`);
* `E1/E2` merged three-peer write statistics show zero failures and P99 below
  40 ms; `E3/E4` the final per-field OLD-vs-NEW reconciliation table agrees
  and `ghost` remains tombstoned.

The coordinator prints the full per-field table
(`field / side / exists / value / pxat_ms / ttl_remaining_ms / meta_version /
fenced`) for every phase and writes `device_cutover_evidence/summary.json`
with every check, the merged latency metrics, memory measurements and switch
drain reports. The process exits non-zero if any check or gate fails.

## Reproduce against real Redis

With the batch laboratory (provisions `redis:7.4-alpine` OLD and NEW and up
to four peer containers; env `LAB_OLD_HOST/PORT`, `LAB_NEW_HOST/PORT`):

```sh
bin/device_cutover_drill                 # full 3-peer acceptance
QUICK=1 bin/device_cutover_drill         # compressed timeline
PEERS=1 MODE=selftest bin/device_cutover_drill
```

On any host with `redis-server` and the repository environment, the offline
helper spawns two loopback Redis instances and three peer processes itself
(the same `LAB_*` contract as the laboratory):

```sh
.venv/bin/python bin/device_cutover_local_drill --quick
.venv/bin/python bin/device_cutover_local_drill --full
```

The protocol integration tests run against the same endpoints
(`LAB_OLD_HOST/PORT`, `LAB_NEW_HOST/PORT`, or `DEVICE_CUTOVER_OLD_URL`):

```sh
PYTHONPATH=. python -m pytest tests/test_device_cutover.py -v
```

Without endpoints the module skips.

## Verification performed during the attempt

The agent sandbox of attempt 003 forbids binding any socket (TCP and Unix)
and the shared Lima laboratory guest's 45 GiB disk was full
(`nerdctl ... no space left on device` writing CNI config) for the whole
attempt, so a live container run could not be launched from the agent shell.
The protocol and orchestration were therefore exercised with the **exact
shipped Lua scripts** under LuaJIT (`lupa 2.8`) plus a Redis-command stub that
models hash field deadlines and lazy expiry, driving the real
`CutoverManager` and the real `scenario.py` three-peer flow in-process:

* `device_cutover_evidence/stub-protocol-pass.log` — 33/33 protocol/manager
  assertions pass (fencing, tombstones, cross-expiry copy, idempotent retry,
  fence rejection, cutover/rollback, 3-thread convergence);
* `device_cutover_evidence/stub-orchestration-pass.log` — the unmodified
  `scenario.py` quick drill with three peer roles finishes
  `DRILL RESULT: PASS` with 27/27 checks and all peer exit codes 0
  (412 accepted writes, 0 failures in the stub run).

These stub runs validate script text, argument indexing, return shapes and
all orchestration/ordering logic; the real Redis 7.4 wire and native field-TTL
behavior is covered by `tests/test_device_cutover.py`,
`--mode selftest` and `bin/device_cutover_local_drill`, which the independent
review environment runs against real `redis-server`.
