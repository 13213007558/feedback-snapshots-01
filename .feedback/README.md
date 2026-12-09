# Initial workspace

Pinned upstream baseline

```sh
uv venv --python 3.13 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```

The isolated Linux environment is documented in .feedback/LAB.md.
