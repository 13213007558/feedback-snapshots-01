# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import httpcore
from httpcore import MockBackend
with httpcore.ConnectionPool(network_backend=MockBackend([b'"'"'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK'"'"'])) as pool:
    result = pool.request('"'"'GET'"'"', '"'"'http://local.test/'"'"')
    assert result.status == 200 and result.content == b'"'"'OK'"'"'
print('"'"'Local baseline passed'"'"')'
```
