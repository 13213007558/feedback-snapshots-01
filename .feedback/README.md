# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'APPS=['"'"'django.contrib.contenttypes'"'"', '"'"'import_export'"'"']

from django.conf import settings
settings.configure(SECRET_KEY='"'"'local-smoke'"'"', DATABASES={'"'"'default'"'"': {'"'"'ENGINE'"'"': '"'"'django.db.backends.sqlite3'"'"', '"'"'NAME'"'"': '"'"':memory:'"'"'}}, INSTALLED_APPS=APPS, USE_TZ=True)
import django
django.setup()


from import_export import fields, resources
class Report(resources.Resource):
    status = fields.Field(attribute='"'"'status'"'"')
assert Report().get_export_headers() == ['"'"'status'"'"']
print('"'"'Local baseline passed'"'"')'
```
