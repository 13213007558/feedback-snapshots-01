# Initial workspace

Upstream commit 4ff06a2f085199b6710946222c5b4a6725d405d2.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
