#!/bin/sh
# Reproducible end-to-end read-only migration audit drill.
# Every script opens source.fs read-only; only target/control/working copies
# and the evidence/ directory are ever written.
set -eu
cd "$(dirname "$0")"
PY=../.venv/bin/python

"$PY" 01_make_source.py
"$PY" 02_baseline.py
"$PY" 03_migrate.py
"$PY" 04_verify.py
"$PY" 05_concurrent.py
"$PY" 06_manifest.py
