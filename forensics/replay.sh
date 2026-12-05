#!/usr/bin/env bash
# Offline, deterministic forensic replay for the Rack CGI vs WEBrick comparison.
# Regenerates forensics/results/*.json, results/comparison.md and MANIFEST.sha256.
# Requires only Ruby (>= 3.1 recommended); Rack 3.2.8 and WEBrick 1.9.1 are vendored.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

RUBY_BIN="${RUBY:-ruby}"
export FORENSIC_REPLAY_AT="${FORENSIC_REPLAY_AT:-2026-12-05T00:00:00+08:00}"

mkdir -p results results/probe-fixtures

echo '[1/5] environment snapshot'
"$RUBY_BIN" replay/run_environment.rb

echo '[2/5] scenario A: CGI + normal mount path (separate process)'
"$RUBY_BIN" replay/run_cgi_mount.rb

echo '[3/5] scenario B/C: WEBrick OPTIONS * and normal path (real parser + adapter)'
"$RUBY_BIN" replay/run_webrick.rb

echo '[4/5] scheme / https matrix'
"$RUBY_BIN" replay/scheme_probe.rb

echo '[5/5] comparison tables + integrity manifest'
"$RUBY_BIN" replay/build_comparison.rb
"$RUBY_BIN" replay/make_manifest.rb

echo
echo 'Replay complete. Key artifacts:'
echo '  results/cgi_mount.json        - scenario A app receipt + CGI wire output'
echo '  results/webrick_star.json     - scenario B app receipt + raw WEBrick meta_vars'
echo '  results/scheme_probe.json     - https/scheme derivation matrix'
echo '  results/comparison.md          - generated field-by-field comparison'
echo '  REPORT.md                      - handoff forensic report (Chinese)'
echo '  MANIFEST.sha256                - SHA-256 manifest for offline verification'
