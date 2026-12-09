#!/bin/bash
# Local two-independent-Redis live run for examples/device_catalog_cutover.rb.
#
# Starts two throwaway redis-server processes (OLD on 127.0.0.1:16379,
# NEW on 127.0.0.1:16380) with ephemeral data under $TMPDIR, waits for PING,
# runs the drill through the repository Ruby environment, and stops the
# servers on exit. The drill itself enables keyspace notifications via
# CONFIG SET.
#
# Usage:
#   examples/device_catalog_local_redis.sh --quick   # fast smoke (default if --quick passed)
#   examples/device_catalog_local_redis.sh           # full ~80-commit scenario
#
# Override ports with DC_LOCAL_OLD_PORT / DC_LOCAL_NEW_PORT.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
redis_server="${REDIS_SERVER:-$(command -v redis-server || echo /opt/homebrew/bin/redis-server)}"
redis_cli="${REDIS_CLI:-$(command -v redis-cli || echo /opt/homebrew/bin/redis-cli)}"
old_port="${DC_LOCAL_OLD_PORT:-16379}"
new_port="${DC_LOCAL_NEW_PORT:-16380}"
run_dir="${TMPDIR:-/tmp}/dc-cutover-redis-$$"
mkdir -p "$run_dir/old" "$run_dir/new"

old_pid="$run_dir/old.pid"
new_pid="$run_dir/new.pid"
old_log="$run_dir/old.log"
new_log="$run_dir/new.log"

cleanup() {
  for pidfile in "$old_pid" "$new_pid"; do
    if [ -f "$pidfile" ]; then
      pid="$(cat "$pidfile" 2>/dev/null || true)"
      [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
    fi
  done
  sleep 0.2
  rm -rf "$run_dir"
}
trap cleanup EXIT INT TERM

echo "starting OLD redis on 127.0.0.1:$old_port ($run_dir/old)"
"$redis_server" --port "$old_port" --bind 127.0.0.1 --daemonize yes \
  --pidfile "$old_pid" --logfile "$old_log" --dir "$run_dir/old" \
  --save '' --appendonly no
echo "starting NEW redis on 127.0.0.1:$new_port ($run_dir/new)"
"$redis_server" --port "$new_port" --bind 127.0.0.1 --daemonize yes \
  --pidfile "$new_pid" --logfile "$new_log" --dir "$run_dir/new" \
  --save '' --appendonly no

wait_ping() {
  local port="$1" name="$2"
  for _ in $(seq 1 50); do
    if "$redis_cli" -h 127.0.0.1 -p "$port" ping 2>/dev/null | grep -q PONG; then
      echo "$name redis ready on $port"
      return 0
    fi
    sleep 0.1
  done
  echo "$name redis did not become ready; logs:" >&2
  tail -20 "$run_dir/$name.log" >&2 || true
  return 1
}
wait_ping "$old_port" old
wait_ping "$new_port" new

export DC_OLD_HOST=127.0.0.1
export DC_OLD_PORT="$old_port"
export DC_NEW_HOST=127.0.0.1
export DC_NEW_PORT="$new_port"

cd "$root"
bash .feedback/ruby-env.sh examples/device_catalog_cutover.rb "$@"
