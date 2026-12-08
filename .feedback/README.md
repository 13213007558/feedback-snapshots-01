# Initial workspace

Upstream commit 1402763668d523ca11404c651f6c7c5b5efb1d9c.

The commands below exercise the upstream library with a small temporary input.

```sh
bash .feedback/install.sh
.venv/bin/python -c 'import runpy; runpy.run_path(".feedback/smoke.py", run_name="__main__")'
```
