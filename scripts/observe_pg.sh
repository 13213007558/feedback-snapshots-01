#!/usr/bin/env bash
# Snapshot PostgreSQL sessions tagged by this service, grouped by generation.
# Distinguishes lingering old transactions from fresh requests with new default.
set -euo pipefail
: "${LAB_OLD_HOST:?}"; : "${LAB_OLD_PORT:?}"; : "${LAB_USER:?}"; : "${LAB_DB:?}"
export PGPASSWORD="${LAB_PASSWORD}"
PSQL=(psql -h "$LAB_OLD_HOST" -p "$LAB_OLD_PORT" -U "$LAB_USER" -d "$LAB_DB" -X)
PREFIX="${1:-dynengine}"
LIT="'${PREFIX//\'/\'\'}'"

"${PSQL[@]}" -P pager=off -c "
select
  application_name,
  state,
  count(*) as backends,
  min(backend_start)::timestamptz(0) as oldest_backend,
  max(xact_start)::timestamptz(0)  as newest_xact,
  coalesce(bool_or(state = 'idle in transaction'), false) as has_open_xact
from pg_stat_activity
where application_name like ${LIT} || '-gen%'
group by application_name, state
order by application_name, state;
"
echo "---- total service backends ----"
"${PSQL[@]}" -Atc "
select count(*) from pg_stat_activity
where application_name like ${LIT} || '-gen%';
"
