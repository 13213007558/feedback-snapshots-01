# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from tempfile import TemporaryDirectory
from pathlib import Path
from coverage import Coverage
with TemporaryDirectory() as temp:
    path = Path(temp) / '"'"'fixture.py'"'"'
    code = '"'"'value = 1\nif value:\n    value += 1\n'"'"'
    path.write_text(code)
    coverage = Coverage(data_file=None, branch=True, config_file=False)
    coverage.start()
    exec(compile(code, str(path), '"'"'exec'"'"'), {})
    coverage.stop()
    assert set(coverage.get_data().lines(str(path.resolve()))) == {1, 2, 3}
print('"'"'Local baseline passed'"'"')'
```
