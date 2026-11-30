# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from ZODB import DB; import transaction; db=DB(None); exec('"'"'with db.transaction() as c:\n    c.root.fixture=42'"'"'); exec('"'"'with db.transaction() as c:\n    assert c.root.fixture==42'"'"'); db.close(); print('"'"'Local baseline passed'"'"')'
```
