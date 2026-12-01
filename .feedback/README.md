# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import asyncio, aiojobs
async def work():
    return '"'"'fixture'"'"'
async def main():
    async with aiojobs.Scheduler(limit=1) as scheduler:
        job = await scheduler.spawn(work())
        assert await job.wait() == '"'"'fixture'"'"'
asyncio.run(main())
print('"'"'Local baseline passed'"'"')'
```
