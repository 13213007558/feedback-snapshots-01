#!/usr/bin/env bash
# Reproduce the offline-SQL and online-DB evidence for the same migration.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

ALEMBIC="${ALEMBIC:-alembic}"

rm -rf evidence app.db
mkdir -p evidence

# Path 1: render offline SQL (no database is touched).  The rendered script is
# written to evidence/offline_upgrade.sql by env.py via its output_buffer.
"$ALEMBIC" upgrade head --sql

# Path 2: apply the same revisions to an ordinary SQLite database.
"$ALEMBIC" upgrade head

python verify_evidence.py
