# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from cachetools import TTLCache
now = [0]
c = TTLCache(2, 2, timer=lambda: now[0])
c['"'"'report'"'"'] = 1
assert c['"'"'report'"'"'] == 1
now[0] = 3
assert '"'"'report'"'"' not in c
print('"'"'Local baseline passed'"'"')'
```
