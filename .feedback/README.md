# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from tortoise.backends.sqlite.client import SqliteClient; import asyncio; db=SqliteClient('"'"':memory:'"'"',connection_name='"'"'fixture'"'"'); exec('"'"'async def main():\n    try:\n        result=await db.execute_query_dict("select 42 as n")\n        assert result==[{"n":42}]\n    finally:\n        await db.close()'"'"'); asyncio.run(main()); print('"'"'Local baseline passed'"'"')'
```
