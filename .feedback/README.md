# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from dataclasses import dataclass
from cattrs import Converter
@dataclass
class Example:
    count: int
c = Converter()
assert c.unstructure(c.structure({'"'"'count'"'"':'"'"'3'"'"'}, Example)) == {'"'"'count'"'"': 3}
print('"'"'Local baseline passed'"'"')'
```
