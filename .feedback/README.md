# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from openapi_spec_validator import validate; validate({'"'"'openapi'"'"':'"'"'3.0.3'"'"','"'"'info'"'"':{'"'"'title'"'"':'"'"'fixture'"'"','"'"'version'"'"':'"'"'1'"'"'},'"'"'paths'"'"':{}}); print('"'"'Local baseline passed'"'"')'
```
