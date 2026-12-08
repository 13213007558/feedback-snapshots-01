# Initial workspace

Upstream commit 4e683a6776fee9d8bc4fc2ecc4ebfc138b021aec.

The commands below exercise the upstream library with a small temporary input.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
