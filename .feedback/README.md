# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'APPS=['"'"'django.contrib.auth'"'"', '"'"'django.contrib.contenttypes'"'"', '"'"'axes'"'"']

from django.conf import settings
settings.configure(SECRET_KEY='"'"'local-smoke'"'"', DATABASES={'"'"'default'"'"': {'"'"'ENGINE'"'"': '"'"'django.db.backends.sqlite3'"'"', '"'"'NAME'"'"': '"'"':memory:'"'"'}}, INSTALLED_APPS=APPS, USE_TZ=True)
import django
django.setup()


from axes.conf import settings as axes_settings
from axes.helpers import get_client_username
from django.test import RequestFactory
req = RequestFactory().get('"'"'/'"'"')
assert get_client_username(req, {'"'"'username'"'"': '"'"'fixture'"'"'}) == '"'"'fixture'"'"'
assert axes_settings.AXES_FAILURE_LIMIT > 0
print('"'"'Local baseline passed'"'"')'
```
