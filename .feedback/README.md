# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from jsonschema_path import SchemaPath
doc = SchemaPath.from_dict({'"'"'sample'"'"': {'"'"'type'"'"': '"'"'string'"'"'}})
with (doc / '"'"'sample'"'"').open() as item:
    assert item == {'"'"'type'"'"': '"'"'string'"'"'}
print('"'"'Local baseline passed'"'"')'
```
