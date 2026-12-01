# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'APPS=['"'"'django.contrib.auth'"'"', '"'"'django.contrib.contenttypes'"'"', '"'"'django_otp'"'"', '"'"'django_otp.plugins.otp_static'"'"', '"'"'two_factor'"'"']

from django.conf import settings
settings.configure(SECRET_KEY='"'"'local-smoke'"'"', DATABASES={'"'"'default'"'"': {'"'"'ENGINE'"'"': '"'"'django.db.backends.sqlite3'"'"', '"'"'NAME'"'"': '"'"':memory:'"'"'}}, INSTALLED_APPS=APPS, USE_TZ=True)
import django
django.setup()


from types import SimpleNamespace
from django.conf import settings
from two_factor.views.utils import get_remember_device_cookie, validate_remember_device_cookie
settings.TWO_FACTOR_REMEMBER_COOKIE_AGE = 60
user = SimpleNamespace(pk=1, password='"'"'fixture'"'"')
cookie = get_remember_device_cookie(user, '"'"'device-1'"'"')
assert validate_remember_device_cookie(cookie, user, '"'"'device-1'"'"')
print('"'"'Local baseline passed'"'"')'
```
