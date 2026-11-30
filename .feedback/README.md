# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import trio; exec('"'"'async def main():\n    s,r=trio.open_memory_channel(1)\n    await s.send(42)\n    assert await r.receive()==42'"'"'); trio.run(main); print('"'"'Local baseline passed'"'"')'
```
