#!/usr/bin/env bash
set -euo pipefail
export PATH="/opt/storage-cargo/bin:${PATH}"
export CARGO_HOME=/opt/storage-cargo RUSTUP_HOME=/opt/storage-rustup
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/work/target
export PYO3_PYTHON=/opt/feedback-venv/bin/python3
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_DEV_INCREMENTAL=false CARGO_PROFILE_DEV_CODEGEN_UNITS=256
cd /work
cargo rustc --lib -- -C codegen-units=1024
SO="$(ls -t /work/target/debug/lib_granian*.so 2>/dev/null | head -1 || true)"
[ -n "$SO" ] || { echo "no cdylib"; exit 1; }
TAG="$(/opt/feedback-venv/bin/python3 -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
if [ -d /tmp/lab-import/granian ]; then
  cp -f "$SO" "/tmp/lab-import/granian/_granian${TAG}"
  echo "TINY_BUILD_OK $SO -> shadow"
fi
/opt/feedback-venv/bin/python3 -c 'from granian._granian import MetricsEndpointStats; print("new API present")'
