# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt
.venv/bin/python -c 'import sys; sys.path.insert(0,'"'"'src'"'"'); import logbook; h=logbook.TestHandler(); h.push_application(); logbook.Logger('"'"'fixture'"'"').info('"'"'local result'"'"'); h.pop_application(); assert h.records[0].message=='"'"'local result'"'"'; print('"'"'Local handler captured a record'"'"')'
```
