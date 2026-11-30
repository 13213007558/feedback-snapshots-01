# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import aiosqlite, asyncio; exec('"'"'async def main():\n    async with aiosqlite.connect(":memory:") as db:\n        cursor=await db.execute("select 42")\n        assert await cursor.fetchone()==(42,)'"'"'); asyncio.run(main()); print('"'"'Local baseline passed'"'"')'
```
