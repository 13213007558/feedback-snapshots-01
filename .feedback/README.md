# Initial workspace

Upstream commit 7ea73730b9b6d413effdd67880970eb3e674974c.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```

The isolated Linux environment is documented in .feedback/LAB.md.
