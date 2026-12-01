# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import execnet
doc = {'"'"'flag'"'"': True, '"'"'values'"'"': [1, '"'"'fixture'"'"']}
assert execnet.loads(execnet.dumps(doc)) == doc
print('"'"'Local baseline passed'"'"')'
```
