# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from aws_xray_sdk.core import xray_recorder; xray_recorder.configure(context_missing='"'"'RUNTIME_ERROR'"'"'); xray_recorder.begin_segment('"'"'fixture'"'"'); assert xray_recorder.current_segment().name=='"'"'fixture'"'"'; xray_recorder.clear_trace_entities(); print('"'"'Local baseline passed'"'"')'
```
