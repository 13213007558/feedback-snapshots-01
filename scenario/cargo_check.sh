#!/usr/bin/env bash
set -uo pipefail
export PATH="/opt/storage-cargo/bin:${PATH}"
export CARGO_HOME=/opt/storage-cargo RUSTUP_HOME=/opt/storage-rustup
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR=/work/target
export PYO3_PYTHON=/opt/feedback-venv/bin/python3
export CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_DEV_INCREMENTAL=false CARGO_PROFILE_DEV_CODEGEN_UNITS=256
cd /work
exec cargo check --lib
