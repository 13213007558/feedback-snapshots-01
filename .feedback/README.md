# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from fido2 import cbor; value={1:'"'"'fixture'"'"',2:[3]}; assert cbor.decode(cbor.encode(value))==value; print('"'"'Local baseline passed'"'"')'
```
