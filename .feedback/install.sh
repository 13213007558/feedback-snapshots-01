#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="/opt/homebrew/opt/libpq/bin:/opt/homebrew/opt/postgresql@17/bin:/opt/homebrew/bin:$HOME/.local/bin:$PATH"
if [ -d /opt/homebrew/opt/openssl@3 ]; then export CPPFLAGS="-I/opt/homebrew/opt/openssl@3/include -I/opt/homebrew/opt/libpq/include" LDFLAGS="-L/opt/homebrew/opt/openssl@3/lib -L/opt/homebrew/opt/libpq/lib"; fi
export UV_NO_CONFIG=1 UV_LINK_MODE=copy
if [ ! -x .venv/bin/python ]; then uv venv --python 3.12 .venv; fi
if [ -s .feedback/requirements.txt ]; then
  uv pip install --python .venv/bin/python -r .feedback/requirements.txt
else
  uv pip install --python .venv/bin/python setuptools wheel Cython cffi pytest
fi
uv pip install --python .venv/bin/python -e .
if [ -f .git/info/exclude ] && ! grep -Fqx '/lib/_psycopg*.so' .git/info/exclude; then
  printf '\n/lib/_psycopg*.so\n' >>.git/info/exclude
fi
