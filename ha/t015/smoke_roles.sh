#!/usr/bin/env bash
set -u
cd /work
mkdir -p ha/t015/run/logs
NEW="postgres://lab:lab@${LAB_NEW_HOST}:${LAB_NEW_PORT}/lab"
ruby -I/work/lib ha/t015/admin.rb migrate "$NEW"
ruby -I/work/lib ha/t015/admin.rb ddl "$NEW"

ruby ha/t015/roles/locker.rb --name smoke-legacy \
  --lib /work/ha/t015/legacy_lib --dsn "$NEW" --workers '10,nil' \
  > ha/t015/run/logs/smoke-legacy.log 2>&1 &
LPID=$!
sleep 7
echo "--- legacy log ---"; cat ha/t015/run/logs/smoke-legacy.log
echo "--- legacy registrations ---"
PGPASSWORD=lab psql -h "$LAB_NEW_HOST" -p "$LAB_NEW_PORT" -U lab -d lab -At \
  -c "select pid, job_schema_version, worker_count from que_lockers order by pid"
kill -TERM "$LPID" 2>/dev/null
sleep 4
kill -KILL "$LPID" 2>/dev/null

ruby ha/t015/roles/locker.rb --name smoke-takeover \
  --lib /work/lib --dsn "$NEW" --workers '10,nil' \
  --claim-versions 1,2 --takeover-versions 1 \
  > ha/t015/run/logs/smoke-takeover.log 2>&1 &
TPID=$!
sleep 7
echo "--- takeover log ---"; cat ha/t015/run/logs/smoke-takeover.log
echo "--- takeover registrations ---"
PGPASSWORD=lab psql -h "$LAB_NEW_HOST" -p "$LAB_NEW_PORT" -U lab -d lab -At \
  -c "select pid, job_schema_version, worker_count from que_lockers order by pid"
kill -TERM "$TPID" 2>/dev/null
sleep 4
kill -KILL "$TPID" 2>/dev/null
echo SMOKE_ROLES_DONE
