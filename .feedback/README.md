# Initial workspace

Upstream commit 1079a96cd8e27d6e1333e03239013cb03467b8cf.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
