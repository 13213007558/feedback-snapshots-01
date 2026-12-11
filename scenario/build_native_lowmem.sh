#!/usr/bin/env bash
set -euo pipefail
PY="${PYO3_PYTHON:-/opt/feedback-venv/bin/python3}"
export PATH="/opt/storage-cargo/bin:${PATH}"
export CARGO_HOME=/opt/storage-cargo
export RUSTUP_HOME=/opt/storage-rustup
export CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/work/target}"
export PYO3_PYTHON="$PY"
export CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_DEV_INCREMENTAL=false
export CARGO_PROFILE_DEV_CODEGEN_UNITS=256
cd /work
cargo build --lib
SO="$(ls -t "$CARGO_TARGET_DIR"/debug/lib_granian*.so 2>/dev/null | head -1 || true)"
[ -n "$SO" ] || { echo "no cdylib"; exit 1; }
TAG="$("$PY" -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
cp -f "$SO" "/tmp/lab-import/granian/_granian${TAG}"
echo "LOWMEM_BUILD_OK $SO"
"$PY" -c 'from granian._granian import MetricsEndpointStats; print("new API present")'
