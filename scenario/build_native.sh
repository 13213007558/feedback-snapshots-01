#!/usr/bin/env bash
# Build the modified Granian native extension inside the Linux lab container
# and place it into the entrypoint's shadow package (/tmp/lab-import/granian).
# Cargo artifacts persist in /work/target across disposable lab containers.
set -euo pipefail

WORK=/work
PY="${PYO3_PYTHON:-/opt/feedback-venv/bin/python3}"
export PATH="/opt/storage-cargo/bin:${PATH}"
export CARGO_HOME=/opt/storage-cargo
export RUSTUP_HOME=/opt/storage-rustup
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/work/target}"
export PYO3_PYTHON="$PY"
# The lab client container is memory-capped; one codegen job is safer.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-1}"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"

cd "$WORK"
cargo build --lib "$@"

SO="$(ls -t "$CARGO_TARGET_DIR"/debug/lib_granian*.so 2>/dev/null | head -1 || true)"
if [ -z "$SO" ]; then
  echo "build_native: no cdylib produced" >&2
  exit 1
fi
TAG="$("$PY" -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
if [ -d /tmp/lab-import/granian ]; then
  cp -f "$SO" "/tmp/lab-import/granian/_granian${TAG}"
  echo "build_native: installed $SO -> /tmp/lab-import/granian/_granian${TAG}"
else
  echo "build_native: shadow dir absent; built $SO (copy manually)"
fi
"$PY" -c 'from granian._granian import MetricsEndpointStats; print("build_native: new metrics API present")'
