# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from cheroot.wsgi import Server
def app(env, start):
    start('"'"'200 OK'"'"', [('"'"'Content-Type'"'"', '"'"'text/plain'"'"')])
    return [b'"'"'OK'"'"']
server = Server(('"'"'127.0.0.1'"'"', 0), app, server_name='"'"'fixture'"'"')
assert server.wsgi_app is app and server.stats['"'"'Enabled'"'"'] is False
print('"'"'Local baseline passed'"'"')'
```
