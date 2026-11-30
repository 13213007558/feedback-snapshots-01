# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from OpenSSL import SSL,crypto; k=crypto.PKey(); k.generate_key(crypto.TYPE_RSA,2048); assert k.bits()==2048 and SSL.Context(SSL.TLS_METHOD); print('"'"'Local baseline passed'"'"')'
```
