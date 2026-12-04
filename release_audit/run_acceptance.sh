#!/bin/sh
# One-command acceptance for the YARD provenance index scenario.
# Prefers the task's Ruby 3.3 feedback toolchain when present.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -x /opt/homebrew/opt/ruby@3.3/bin/ruby ]; then
  RUBY_BIN=/opt/homebrew/opt/ruby@3.3/bin/ruby
elif command -v ruby >/dev/null 2>&1; then
  RUBY_BIN=ruby
else
  echo "error: no Ruby interpreter found" >&2
  exit 2
fi
echo "Using $RUBY_BIN ($($RUBY_BIN -v 2>&1))"
exec "$RUBY_BIN" "$HERE/run_acceptance.rb" "$@"
