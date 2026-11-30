# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from django.conf import settings; settings.configure(SECRET_KEY='"'"'fixture'"'"',INSTALLED_APPS=['"'"'django.contrib.auth'"'"','"'"'django.contrib.contenttypes'"'"','"'"'rest_framework'"'"']); import django; django.setup(); from drf_spectacular.plumbing import build_basic_type; assert build_basic_type(str)=={'"'"'type'"'"':'"'"'string'"'"'}; print('"'"'Local baseline passed'"'"')'
```
