# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'APPS=['"'"'django.contrib.contenttypes'"'"', '"'"'safedelete'"'"']

from django.conf import settings
settings.configure(SECRET_KEY='"'"'local-smoke'"'"', DATABASES={'"'"'default'"'"': {'"'"'ENGINE'"'"': '"'"'django.db.backends.sqlite3'"'"', '"'"'NAME'"'"': '"'"':memory:'"'"'}}, INSTALLED_APPS=APPS, USE_TZ=True)
import django
django.setup()


from django.db import connection, models
from safedelete.models import SafeDeleteModel
class Report(SafeDeleteModel):
    title = models.CharField(max_length=12)
    class Meta:
        app_label = '"'"'safedelete'"'"'
with connection.schema_editor() as schema:
    schema.create_model(Report)
r = Report.objects.create(title='"'"'fixture'"'"')
r.delete()
assert not Report.objects.filter(pk=r.pk).exists()
assert Report.all_objects.filter(pk=r.pk).exists()
print('"'"'Local baseline passed'"'"')'
```
