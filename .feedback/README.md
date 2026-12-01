# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from tenacity import retry, stop_after_attempt
seen = []
@retry(stop=stop_after_attempt(2))
def work():
    seen.append(1)
    if len(seen) == 1:
        raise RuntimeError('"'"'temporary'"'"')
    return '"'"'complete'"'"'
assert work() == '"'"'complete'"'"' and len(seen) == 2
print('"'"'Local baseline passed'"'"')'
```
