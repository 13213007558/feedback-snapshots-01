# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from marshmallow import Schema, fields
class Sample(Schema):
    count = fields.Integer(required=True)
assert Sample().load({'"'"'count'"'"': '"'"'4'"'"'}) == {'"'"'count'"'"': 4}
print('"'"'Local baseline passed'"'"')'
```
