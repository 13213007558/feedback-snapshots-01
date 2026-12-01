# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import structlog
from structlog.testing import capture_logs
with capture_logs() as entries:
    structlog.get_logger().bind(phase='"'"'read'"'"').info('"'"'fixture'"'"')
assert entries[0]['"'"'phase'"'"'] == '"'"'read'"'"' and entries[0]['"'"'event'"'"'] == '"'"'fixture'"'"'
print('"'"'Local baseline passed'"'"')'
```
