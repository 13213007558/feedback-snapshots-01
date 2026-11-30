# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -m pytest -q -o addopts= src/zope/security/tests/test_checker.py -k 'not btree and not duplicate and not testMultiChecker'
```
