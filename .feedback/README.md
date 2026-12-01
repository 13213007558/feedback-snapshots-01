# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pathlib import Path
from tempfile import TemporaryDirectory
from bandit.core.config import BanditConfig
from bandit.core.manager import BanditManager
with TemporaryDirectory() as temp:
    file = Path(temp) / '"'"'fixture.py'"'"'
    file.write_text('"'"'def response():\n    return 42\n'"'"')
    manager = BanditManager(BanditConfig(), '"'"'file'"'"')
    manager.discover_files([str(file)])
    manager.run_tests()
    assert manager.files_list == [str(file)] and not manager.results
print('"'"'Local baseline passed'"'"')'
```
