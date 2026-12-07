#!/usr/bin/env bash
# Repeatable release gate for the X-Ray SDK two-path destination check.
#
# Verifies, with the REAL installed aws-xray-sdk-python:
#   - sampling control-plane requests (GetSamplingRules/GetSamplingTargets)
#     go to the DaemonConfig TCP role (HTTP endpoint of the X-Ray daemon);
#   - trace segments go to the DaemonConfig UDP role (UDP datagrams);
#   - the two addresses are adjusted independently, one end per stage;
#   - the segment side keeps the approved address while sampling changes.
#
# Outputs two handoff path-evidence bundles plus run-report.json under
# release-checks/evidence/. Exit code 0 == release gate PASS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON="$(command -v python3)"
else
  echo "ERROR: no Python interpreter found (looked for ${REPO_ROOT}/.venv/bin/python and python3)." >&2
  exit 2
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
cd "${SCRIPT_DIR}"

echo "Using Python: ${PYTHON}"
echo "Repo root   : ${REPO_ROOT}"
"${PYTHON}" -m xray_path_check.orchestrator "$@"
