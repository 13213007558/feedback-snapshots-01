# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from environ import Env
assert Env().int('"'"'FEEDBACK_SMOKE_UNUSED_OPTION'"'"', default=3) == 3
assert Env.db_url_config('"'"'sqlite:////tmp/fixture.sqlite3'"'"')['"'"'ENGINE'"'"'] == '"'"'django.db.backends.sqlite3'"'"'
print('"'"'Local baseline passed'"'"')'
```
