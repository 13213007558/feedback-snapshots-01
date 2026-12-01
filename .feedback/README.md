# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from loguru import logger
out = []
h = logger.add(out.append, format='"'"'{message}'"'"')
logger.info('"'"'fixture'"'"')
logger.remove(h)
assert out[0].strip() == '"'"'fixture'"'"'
print('"'"'Local baseline passed'"'"')'
```
