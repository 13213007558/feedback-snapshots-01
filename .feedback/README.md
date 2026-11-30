# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from authzed.api.v1 import ObjectReference,SubjectReference; a=ObjectReference(object_type='"'"'report'"'"',object_id='"'"'local'"'"'); assert SubjectReference(object=a).object.object_id=='"'"'local'"'"'; print('"'"'Local baseline passed'"'"')'
```
