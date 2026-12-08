# Initial workspace

Upstream commit d0ae46d9a3910de18fed0b229319ef01974bb4e2.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
