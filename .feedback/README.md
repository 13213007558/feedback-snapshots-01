# Initial workspace

Upstream commit ced72c7bd160fd26a3475f3fdbcf1894436acb74.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
