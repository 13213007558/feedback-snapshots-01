#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
ruby_bin=/opt/homebrew/opt/ruby@3.3/bin
if [ ! -x "$ruby_bin/ruby" ]; then ruby_bin="$(dirname "$(command -v ruby)")"; fi
export GEM_HOME="$root/.venv/gems"
export GEM_PATH="$GEM_HOME"
export PATH="$ruby_bin:$GEM_HOME/bin:$PATH"
cd "$root"
exec "$ruby_bin/ruby" -I "$root/lib" "$@"
