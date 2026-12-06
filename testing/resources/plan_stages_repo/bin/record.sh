#!/usr/bin/env bash
set -eu

label=$1
shift

printf '%s\n' "$@" > "${RECORD_DIR:?}/${label}.txt"
