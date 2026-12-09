#!/usr/bin/env bash
# T13 one-shot verification inside the feedback Linux lab container.
# The lab worker provides LAB_OLD_HOST/LAB_NEW_HOST/LAB_USER/LAB_PASSWORD/LAB_DB.
set -u
cd /work
export PYTHONUNBUFFERED=1
export TZ=UTC
echo "T13_LAB_CHECK start python=$(python --version 2>&1)"
python -c "import sys; sys.path.insert(0,'/tmp/lab-import'); import asyncpg; print('T13_ASYNCPG', asyncpg.__version__, asyncpg.__file__)"
echo "T13_LAB_CHECK pytest"
python tools/t13_lab_entry.py pytest tests/test_t13_readafterwrite.py -q -p no:cacheprovider
pytest_rc=$?
echo "T13_LAB_CHECK pytest_rc=${pytest_rc}"
echo "T13_LAB_CHECK experiment quick"
python tools/t13_lab_entry.py experiment --quick
exp_rc=$?
echo "T13_LAB_CHECK experiment_rc=${exp_rc}"
if [ "${pytest_rc}" -ne 0 ] || [ "${exp_rc}" -ne 0 ]; then
  echo "T13_LAB_CHECK FAIL pytest=${pytest_rc} experiment=${exp_rc}"
  exit 1
fi
echo "T13_LAB_CHECK PASS"
