# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from distlib.version import NormalizedVersion
assert NormalizedVersion('"'"'1.2'"'"') < NormalizedVersion('"'"'1.3'"'"')
print('"'"'Local baseline passed'"'"')'
```
