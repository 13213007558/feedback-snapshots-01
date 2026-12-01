# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pydantic_settings import BaseSettings
class Settings(BaseSettings):
    workers: int = 1
assert Settings(workers='"'"'3'"'"').model_dump() == {'"'"'workers'"'"': 3}
print('"'"'Local baseline passed'"'"')'
```
