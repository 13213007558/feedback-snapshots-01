#!/usr/bin/env bash
# Focused reproduction of the acceptance evidence:
#   two branches merge at the next revision; the operator approved only part
#   of the migrations (branch A chain + the merge point, but NOT branch B's
#   b001_beta which the merge depends on). The preflight gate must stop at
#   the planning phase (exit code 3), run no migration, and leave the
#   alembic_version table readable at the baseline revision.
#
# Usage:  deliverables/approval-preflight/reproduce_rejection.sh
# Requires: the repository virtualenv at .venv (or any Python with alembic
# and SQLAlchemy installed; PYTHONPATH is pointed at the repo root).

set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
FIXTURES="$SCRIPT_DIR/fixtures"

if [ -x "$REPO_ROOT/.venv/bin/python" ]; then
  PY="$REPO_ROOT/.venv/bin/python"
else
  PY="$(command -v python3 || command -v python)"
fi
export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1

WORK="$(mktemp -d "${TMPDIR:-/tmp}/alembic-reject-XXXXXX")"
echo "[repro] repo root : $REPO_ROOT"
echo "[repro] python    : $PY"
echo "[repro] temp work : $WORK"

cp -R "$FIXTURES/migrations" "$WORK/migrations"
cp -R "$FIXTURES/approvals" "$WORK/approvals"
DB="$WORK/db.sqlite"
DB_URL="sqlite:///$DB"

echo
echo "== step 1: seed the shared baseline (approve 0001_base, real upgrade) =="
"$PY" -m alembic.approval \
  --script-dir "$WORK/migrations" \
  --db-url "$DB_URL" \
  --target 0001_base \
  --approved-file "$WORK/approvals/approve_base.json"
SEED_RC=$?
if [ "$SEED_RC" -ne 0 ]; then
  echo "[repro] baseline seeding failed (rc=$SEED_RC)" >&2
  exit 1
fi

echo
echo "== step 2: gated upgrade to the merge with a partial approval =="
echo "   (approval covers 0001_base/a001_alpha/a002_alpha/m0001_merge;"
echo "    b001_beta is missing even though m0001_merge depends on it)"
set +e
"$PY" -m alembic.approval \
  --script-dir "$WORK/migrations" \
  --db-url "$DB_URL" \
  --target m0001_merge \
  --approved-file "$WORK/approvals/approve_merge_minus_beta.json" \
  >"$WORK/reject.stdout" 2>"$WORK/reject.stderr"
REJECT_RC=$?

cat "$WORK/reject.stdout"
echo "--- stderr ---"
cat "$WORK/reject.stderr"
echo "[repro] rejected process exit code: $REJECT_RC (expected 3)"

echo
echo "== step 3: independent SQLite read after the program stopped =="
"$PY" - "$DB" <<'PY'
import sqlite3
import sys

db = sys.argv[1]
con = sqlite3.connect(db)
tables = [
    r[0]
    for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    )
]
versions = [r[0] for r in con.execute("SELECT version_num FROM alembic_version")]
print(f"[repro] tables         : {tables}")
print(f"[repro] alembic_version: {versions}")
con.close()

assert versions == ["0001_base"], versions
assert tables == ["alembic_version", "base_info"], tables
print("[repro] version table readable and unchanged at 0001_base; no DDL ran.")
PY
DB_CHECK_RC=$?

if [ "$REJECT_RC" -eq 3 ] && [ "$DB_CHECK_RC" -eq 0 ]; then
  echo
  echo "REJECTION_PROOF_OK: stopped at planning phase (rc=3); version table readable."
  echo "[repro] evidence files: $WORK/reject.stdout, $WORK/reject.stderr"
  exit 0
fi

echo "REJECTION_PROOF_FAILED: reject_rc=$REJECT_RC db_check_rc=$DB_CHECK_RC" >&2
exit 1
