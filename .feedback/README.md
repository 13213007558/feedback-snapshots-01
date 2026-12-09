# Initial workspace

Upstream commit 08f09eda118b6ee050f93fe645711f5d7051c2ed.

The commands below exercise the upstream library with a small temporary input.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```

## FB-20261209-SS-R27 cross-Hub notification acceptance

`.feedback/verify_cross_hub.py` reproduces the incident topology (two live
Hubs in two native threads, each with its own `ThreadPool` of file-read
workers), drives synchronized timeout/completion collisions on both loops,
runs sustained healthy traffic on the second Hub, and checks exactly-once
terminal delivery, owner-Hub routing, zero new timeouts on the healthy Hub,
reclamation of per-request watchers, and < 8 MiB extra resident memory:

```sh
.venv/bin/python .feedback/verify_cross_hub.py --quick   # fast smoke
.venv/bin/python .feedback/verify_cross_hub.py           # full sweep
PURE_PYTHON=1 .venv/bin/python .feedback/verify_cross_hub.py --quick
```

The regression tests live in `src/gevent/tests/test__event.py`
(`TestAsyncResultCrossThread.test_concurrent_foreign_notify_registration_is_exactly_once`)
and `src/gevent/tests/test__threadpool.py`
(`TestCrossHubNotification`).

