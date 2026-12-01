# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from boltons.iterutils import remap
assert remap({'"'"'x'"'"': [1, 2]}, visit=lambda p, k, v: v != 1) == {'"'"'x'"'"': [2]}
print('"'"'Local baseline passed'"'"')'
```
