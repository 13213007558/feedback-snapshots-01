# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt
.venv/bin/python -c 'import html5lib; assert html5lib.parseFragment('"'"'<p>fixture</p>'"'"')[0].text=='"'"'fixture'"'"'; print('"'"'Local baseline passed'"'"')'
```
