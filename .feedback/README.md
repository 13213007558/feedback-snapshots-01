# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pre_commit.clientlib import load_config; import tempfile, pathlib; f=tempfile.NamedTemporaryFile(mode='"'"'w'"'"',suffix='"'"'.yaml'"'"'); f.write('"'"'repos: []\n'"'"'); f.flush(); assert load_config(f.name)['"'"'repos'"'"']==[]; print('"'"'Local baseline passed'"'"')'
```
