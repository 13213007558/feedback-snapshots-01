# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import idna
label = '"'"'bücher.example'"'"'
assert idna.decode(idna.encode(label)) == label
print('"'"'Local baseline passed'"'"')'
```
