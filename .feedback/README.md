# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
c = Component(name='"'"'fixture'"'"', version='"'"'1.0'"'"')
b = Bom(components=[c])
assert next(iter(b.components)).name == '"'"'fixture'"'"'
print('"'"'Local baseline passed'"'"')'
```
