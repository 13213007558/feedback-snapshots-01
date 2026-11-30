# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import sqlalchemy as sa; from flask import Flask; from flask_sqlalchemy_lite import SQLAlchemy; app=Flask('"'"'fixture'"'"'); app.config['"'"'SQLALCHEMY_ENGINES'"'"']={'"'"'default'"'"':'"'"'sqlite://'"'"'}; extension=SQLAlchemy(app); exec('"'"'with app.app_context():\n    assert extension.session.execute(sa.text("select 42")).scalar()==42'"'"'); print('"'"'Local baseline passed'"'"')'
```
