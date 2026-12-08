#!/usr/bin/env bash
# Sample total + per-generation backend counts every INTERVAL seconds.
# Emits CSV: t,total,gen1,gen2,gen3,open_xacts
set -euo pipefail
: "${LAB_OLD_HOST:?}"; : "${LAB_OLD_PORT:?}"; : "${LAB_USER:?}"; : "${LAB_DB:?}"
export PGPASSWORD="${LAB_PASSWORD}"
INTERVAL="${1:-0.1}"
PREFIX="${2:-dynengine}"
OUT="${3:-/dev/stdout}"

# Quote the prefix as a safe SQL string literal (single quotes doubled).
LIT="'${PREFIX//\'/\'\'}'"

echo "t,total,gen1,gen2,gen3,open_xacts" > "$OUT"
while true; do
  psql -h "$LAB_OLD_HOST" -p "$LAB_OLD_PORT" -U "$LAB_USER" -d "$LAB_DB" -X -At -F ',' <<SQL >> "$OUT"
select
  extract(epoch from clock_timestamp())::bigint,
  count(*) filter (where application_name like ${LIT} || '-gen%'),
  count(*) filter (where application_name = ${LIT} || '-gen1'),
  count(*) filter (where application_name = ${LIT} || '-gen2'),
  count(*) filter (where application_name = ${LIT} || '-gen3'),
  count(*) filter (where application_name like ${LIT} || '-gen%'
                   and state = 'idle in transaction')
from pg_stat_activity;
SQL
  sleep "$INTERVAL"
done
