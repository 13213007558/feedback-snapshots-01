# Validation notes (T27)

## Library patch (workspace `kombu/transport/redis.py`)

Lease-generation fencing for the Redis QoS restore/ack paths plus deterministic
lease lineage on restored messages. New unit tests in
`t/unit/transport/test_redis.py` cover the fenced restore (superseded vs
restored), lineage stamping, claim-score tracking, fenced reject/shutdown
restore and fenced ack CAS (including a stale-generation ack that must not
remove a newer record).

Commands run in the workspace venv (Python 3.12, redis-py 8.2.0, pytest 9.2.0):

```sh
.venv/bin/python -m pytest t/unit/transport/test_redis.py -q
# 413 passed, 4 skipped
.venv/bin/python -m pytest t/unit/transport/test_redis.py \
  t/unit/transport/test_transport.py t/unit/transport/test_base.py \
  t/unit/transport/virtual/ t/unit/test_simple.py t/unit/test_message.py \
  t/unit/test_connection.py -q
# 729 passed, 9 skipped
.venv/bin/python .feedback/smoke.py
# baseline OK
```

## Drill self-checks

`cutover_t27/verify.py` was exercised against a synthetic archived run whose
report/deliveries mirror the real topology; all 11 checks pass and
`verify_run_dir` exits 0.

## Live two-Redis lab run

The authoritative acceptance run is:

```sh
python3 .feedback/lab.py --seconds 220 -- \
  python /work/cutover_t27/drill.py
```

During this agent session the shared Lima laboratory
(`.../launch-20261210-0000-system-storage/laboratory`, instance `sysstore`)
was unable to create containers/networks because its guest filesystem was
full; every lab request failed before the drill process started with:

```
level=fatal msg="filesystem error
write /home/apple.guest/.local/share/nerdctl/filesystem-ops/...-in-progress:
no space left on device"
```

The sandbox blocks the Lima control socket / SSH / Docker socket
(`Operation not permitted`), so the guest disk cannot be pruned from the
agent shell. Roughly 80 automatic retries are summarized in
`cutover_t27/lab_retry_status.log` and `cutover_t27/lab_retry2_status.log`
(one line per attempt with exit code and `DISK_FULL_RETRY`); the direct
fatal output is in `cutover_t27/lab_drill_run1.log`.

Once the fixture disk is recovered, the same command produces
`cutover_t27/runs/<LAB_EXPERIMENT>/report.json` and the drill's exit code
(or `python -m cutover_t27.verify <run_dir>`) gives the clause-by-clause
result. The drill is also runnable against any two local Redis instances via
`T27_OLD_URL` / `T27_NEW_URL`.
