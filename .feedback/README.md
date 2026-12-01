# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from fakeredis import FakeRedis
from rq import Queue
connection = FakeRedis()
q = Queue('"'"'fixture'"'"', connection=connection)
job = q.enqueue('"'"'builtins.sum'"'"', [1, 2])
assert q.fetch_job(job.id).args == ([1, 2],)
assert q.count == 1
print('"'"'Local baseline passed'"'"')'
```
