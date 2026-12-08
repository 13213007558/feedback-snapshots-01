# Initial workspace

Upstream commit 1fbe0dfda54291a756cf312353599a408abbbdd0.

The commands below exercise the upstream library with a small temporary input.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e nats
.venv/bin/python .feedback/smoke.py
```
