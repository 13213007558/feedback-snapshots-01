# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import socketio; from socketio.packet import Packet,EVENT; assert Packet(encoded_packet=Packet(EVENT,data=['"'"'demo'"'"',42],namespace='"'"'/room'"'"').encode()).data==['"'"'demo'"'"',42]; assert socketio.Server(async_mode='"'"'threading'"'"'); print('"'"'Local baseline passed'"'"')'
```

The serializer acceptance checks (`tests/common/test_serializer_contract.py`)
compare JSON and MsgPack round trips, so they import `msgpack` directly. The
runtime library still does not depend on `msgpack` unless the `msgpack`
serializer is selected.
