# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import curio; exec('"'"'async def main():\n    q=curio.Queue()\n    await q.put(42)\n    assert await q.get()==42'"'"'); curio.run(main); print('"'"'Local baseline passed'"'"')'
```
