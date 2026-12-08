# Local Linux test workspace

The prepared worktree can be used on the host or mounted at `/work` in the
batch's isolated Linux fixture. The launcher returns each client's exit code
and captured output. Run it from the repository with the host Python.

```sh
python3 .feedback/lab.py -- python --version
python3 .feedback/lab.py --peers 3 -- python -c 'import os, socket; print(os.environ["LAB_PEER"], socket.gethostname())'
```

Each invocation creates a new Linux environment. Use one invocation for
operations that must share server processes and live state. For concurrent
runs, each client gets a separate container and a shared worktree. The
`LAB_EXPERIMENT` identifier and integer `LAB_PEER` make it possible to
coordinate test data across clients. Up to four clients may run together.

Where the exercise uses backing services, use `LAB_OLD_HOST` and
`LAB_OLD_PORT`. Cutover exercises also receive `LAB_NEW_HOST` and
`LAB_NEW_PORT`. The pair operates within a private experiment network.
PostgreSQL and RabbitMQ test credentials are in `LAB_USER` and
`LAB_PASSWORD`. PostgreSQL also uses `LAB_DB`. The environment provides
Python, Ruby, shell utilities and strace. It starts with the upstream
dependency versions recorded by the preparation baseline.

## Throttlable backup acceptance (SS-261208-R23)

The in-place fix adds `aiosqlite.Connection.backup_cooperative()` with
`aiosqlite.BackupControl` (`throttle()` / `restore()` / `pause()`), a
per-slice worker-thread backup loop, atomic verified publication, and
worker-thread `BKMARK` trace markers.

The end-to-end acceptance for the 250 ms yield, consistent published
backup, strace correlation, PID stability and 64 MiB / 3× timing criteria
lives in `.feedback/acceptance/` (see its `README.md` and
`.feedback/evidence/VERIFICATION.md` for the passing run). Run it in the
isolated Linux fixture with strace:

```sh
python3 .feedback/lab.py --seconds 240 -- bash .feedback/acceptance/run_lab.sh
```

The latest canonical run (`20261208T173922Z-lab`) exits 0: bench max
short-request latency 0.36 ms during throttle, ratio 1.75× of exclusive,
`integrity_check=ok` with all 116,000 base rows and overlapping live
writes, and the strace correlation reports `pass: true` on the connection
worker TID.
