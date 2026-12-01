# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from tomlkit import parse, dumps
doc = parse('"'"'# fixture\nport = 3\n'"'"')
doc['"'"'port'"'"'] = 4
assert dumps(doc).startswith('"'"'# fixture'"'"') and parse(dumps(doc))['"'"'port'"'"'] == 4
print('"'"'Local baseline passed'"'"')'
```
