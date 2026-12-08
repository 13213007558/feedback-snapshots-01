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
