# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'APPS=[]

from django.conf import settings
settings.configure(SECRET_KEY='"'"'local-smoke'"'"', DATABASES={'"'"'default'"'"': {'"'"'ENGINE'"'"': '"'"'django.db.backends.sqlite3'"'"', '"'"'NAME'"'"': '"'"':memory:'"'"'}}, INSTALLED_APPS=APPS, USE_TZ=True)
import django
django.setup()


from model_utils import Choices
levels = Choices(('"'"'draft'"'"', '"'"'DRAFT'"'"', '"'"'Draft'"'"'), ('"'"'done'"'"', '"'"'DONE'"'"', '"'"'Done'"'"'))
assert levels.DONE == '"'"'done'"'"'
assert list(levels)[0] == ('"'"'draft'"'"', '"'"'Draft'"'"')
print('"'"'Local baseline passed'"'"')'
```
