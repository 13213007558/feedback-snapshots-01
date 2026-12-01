# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from zope.interface import Interface
from zope.interface.registry import Components
class IService(Interface): pass
registry = Components('"'"'fixture'"'"')
obj = object()
registry.registerUtility(obj, IService)
assert registry.queryUtility(IService) is obj
print('"'"'Local baseline passed'"'"')'
```
