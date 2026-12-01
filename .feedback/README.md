# Local development setup

Python 3.12

Run from the repository root:

```sh
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r .feedback/requirements.txt -e .
.venv/bin/python -c 'from pluggy import HookimplMarker, HookspecMarker, PluginManager
spec, impl = HookspecMarker('"'"'fixture'"'"'), HookimplMarker('"'"'fixture'"'"')
class Spec:
    @spec
    def count(self, n): ...
class Plugin:
    @impl
    def count(self, n): return n + 1
pm = PluginManager('"'"'fixture'"'"')
pm.add_hookspecs(Spec)
pm.register(Plugin())
assert pm.hook.count(n=2) == [3]
print('"'"'Local baseline passed'"'"')'
```
