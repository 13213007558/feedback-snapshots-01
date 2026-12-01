# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from asgiref.sync import async_to_sync, sync_to_async
async def work():
    return await sync_to_async(str)(42)
assert async_to_sync(work)() == '"'"'42'"'"'
print('"'"'Local baseline passed'"'"')'
```
