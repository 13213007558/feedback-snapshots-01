# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from packaging.requirements import Requirement
r = Requirement('"'"'fixture>=1,<2'"'"')
assert '"'"'1.3'"'"' in r.specifier and '"'"'2.1'"'"' not in r.specifier
print('"'"'Local baseline passed'"'"')'
```
