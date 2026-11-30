# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python .feedback/python-baseline.py -m pytest -q -o addopts= tests/backends/test_chainer.py
```

The editable builder generates an untracked license. The baseline archives that local output under the Git metadata.
