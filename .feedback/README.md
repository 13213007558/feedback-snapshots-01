# Initial workspace

Upstream commit 13b01910da3fe01b8241c31cc86eccb1301a2d39.

The commands below exercise the upstream library with a small temporary input.

For live tracing or service cutover, see `.feedback/LAB.md`.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
