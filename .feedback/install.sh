#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/libpq/bin:/opt/homebrew/opt/postgresql@17/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
export UV_NO_CONFIG=1 UV_LINK_MODE=copy
if [ ! -x .venv/bin/python ]; then uv venv --python 3.12 .venv; fi
if [ -s .feedback/requirements.txt ]; then
  uv pip install --python .venv/bin/python -r .feedback/requirements.txt
else
  uv pip install --python .venv/bin/python setuptools wheel Cython cffi pytest
fi
.venv/bin/python -m cython -3 msgpack/_cmsgpack.pyx
uv pip install --python .venv/bin/python -e .
