# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from apispec import APISpec; s=APISpec(title='"'"'fixture'"'"',version='"'"'1.0'"'"',openapi_version='"'"'3.0.3'"'"'); s.components.schema('"'"'Thing'"'"',{'"'"'type'"'"':'"'"'object'"'"'}); assert s.to_dict()['"'"'components'"'"']['"'"'schemas'"'"']['"'"'Thing'"'"']=={'"'"'type'"'"':'"'"'object'"'"'}; print('"'"'Local component schema passed'"'"')'
```
