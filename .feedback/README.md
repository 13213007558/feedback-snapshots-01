# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from dateutil.parser import isoparse
assert isoparse('"'"'2025-01-02T13:04:00Z'"'"').date().isoformat() == '"'"'2025-01-02'"'"'
print('"'"'Local baseline passed'"'"')'
```
