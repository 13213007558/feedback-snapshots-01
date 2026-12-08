#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/libpq/bin:/opt/homebrew/opt/postgresql@17/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
if [ -d /opt/homebrew/opt/leveldb ]; then export CPPFLAGS="-I/opt/homebrew/opt/leveldb/include" LDFLAGS="-L/opt/homebrew/opt/leveldb/lib"; fi
if [ "$(uname)" = Darwin ]; then export CXXFLAGS="-fno-rtti"; fi
export UV_NO_CONFIG=1 UV_LINK_MODE=copy
if [ ! -x .venv/bin/python ]; then uv venv --python 3.12 .venv; fi
if [ -s .feedback/requirements.txt ]; then
  uv pip install --python .venv/bin/python -r .feedback/requirements.txt
else
  uv pip install --python .venv/bin/python setuptools wheel Cython cffi pytest Cython
fi
.venv/bin/python -m cython --cplus --fast-fail plyvel/_plyvel.pyx
uv pip install --python .venv/bin/python --reinstall-package plyvel -e .
