#!/usr/bin/env sh
# Apply the two precision-tier schemas. Runs once after the databases accept
# connections; safe to re-run because every statement uses IF NOT EXISTS.
set -eu

echo "applying legacy schema..."
psql "$DUALWRITE_LEGACY_DSN" -v ON_ERROR_STOP=1 -f /sql/01_legacy.sql

echo "applying staging schema..."
psql "$DUALWRITE_STAGING_DSN" -v ON_ERROR_STOP=1 -f /sql/02_staging.sql

echo "schemas applied."
