# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pythonjsonlogger.json import JsonFormatter; import json,logging; f=JsonFormatter(); record=logging.LogRecord('"'"'fixture'"'"',20,'"'"'x'"'"',1,'"'"'test'"'"',None,None); assert json.loads(f.format(record))['"'"'message'"'"']=='"'"'test'"'"'; print('"'"'Local baseline passed'"'"')'
```
