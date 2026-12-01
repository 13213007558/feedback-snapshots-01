#!/bin/sh
set -eu
if [ -x /opt/homebrew/opt/ruby@3.3/bin/ruby ]; then
  PATH="/opt/homebrew/opt/ruby@3.3/bin:$PATH"
fi
export PATH
export BUNDLE_GEMFILE="$PWD/.feedback/Gemfile"
export BUNDLE_PATH="$PWD/.venv/gems"
export BUNDLE_IGNORE_CONFIG=1
export BUNDLE_GLOBAL_GEM_CACHE=false
build_sqlite() {
  local_build="$PWD/.venv/sqlite3-native"
  source_dir="$PWD/ext/sqlite3"
  [ ! -f "$local_build/sqlite3/sqlite3_native.bundle" ] || return 0
  mkdir -p "$local_build/sqlite3"
  (
    cd "$local_build"
    bundle exec ruby "$source_dir/extconf.rb" --enable-system-libraries
    make -j2
    cp sqlite3_native.bundle sqlite3/
  )
}
if [ "$1" = install ]; then
  bundle check >/dev/null 2>&1 || bundle install --jobs 2 --retry 1
  build_sqlite
  exit 0
fi
export RUBYLIB="$PWD/.venv/sqlite3-native${RUBYLIB:+:$RUBYLIB}"
exec bundle exec "$@"
