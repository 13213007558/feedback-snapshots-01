#!/bin/sh
# Run every registry test file with the repository's pinned Ruby/Sequel env.
set -e
root="$(cd "$(dirname "$0")/.." && pwd)"
for f in "$root"/device_registry/test/*_test.rb; do
  sh "$root/.feedback/ruby-env.sh" "$f"
done
