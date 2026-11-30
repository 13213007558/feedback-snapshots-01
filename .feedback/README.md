# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from engineio.packet import Packet,MESSAGE; from engineio.payload import Payload; d=Payload([Packet(MESSAGE,'"'"'fixture'"'"')]); assert Payload(encoded_payload=d.encode()).packets[0].data=='"'"'fixture'"'"'; print('"'"'Local baseline passed'"'"')'
```
