# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= tests/compression/test_lz4.py
```

To populate upstream test fixtures in a fresh checkout, run `git lfs install --local`, `git lfs fetch origin HEAD`, and `git lfs checkout`.
