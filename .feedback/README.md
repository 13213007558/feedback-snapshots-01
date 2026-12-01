# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'import json
from packaging.version import Version
from pip_audit._format.json import JsonFormat
from pip_audit._service.interface import ResolvedDependency
dep = ResolvedDependency('"'"'fixture-package'"'"', Version('"'"'1.0'"'"'))
data = json.loads(JsonFormat(output_desc=False, output_aliases=False).format({dep: []}, []))
assert any(r['"'"'name'"'"'] == '"'"'fixture-package'"'"' for r in data['"'"'dependencies'"'"'])
print('"'"'Local baseline passed'"'"')'
```
