# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pyu2f.model import RegisteredKey; k=RegisteredKey(bytearray([1,2])); assert list(k.key_handle)==[1,2]; print('"'"'Local baseline passed'"'"')'
```
