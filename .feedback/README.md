# Initial workspace

Upstream commit 28c6e5779f2b76d55474914607291a3821502000.

The commands below exercise the upstream library with a small temporary input.

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/smoke.py
```
