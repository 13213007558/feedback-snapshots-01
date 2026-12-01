#!/usr/bin/env bash
# End-to-end, fully offline demonstration.
#
# 1. Inventory every document each root actually needs, with its effective
#    identifier(s).  --strict exits 1 because of the one deliberately broken
#    catalog registration.
# 2. Replay validation through the catalog-only, network-free resolver.
# 3. Materialize a self-contained dist and cross-check it with the unmodified
#    check-jsonschema CLI (no network, no extra flags).
set -eu
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
PY="$REPO/.venv/bin/python"; [ -x "$PY" ] || PY="$(command -v python3)"
CJ="$REPO/.venv/bin/check-jsonschema"; [ -x "$CJ" ] || CJ="$(command -v check-jsonschema)"
cd "$ROOT"
mkdir -p build reports

echo "################ 1. OFFLINE INVENTORY ################"
set +e
"$PY" tools/offline_inventory.py --bundle-root . inventory \
  --catalog catalog/catalog.json \
  --root schemas/roots/root-relative.json \
  --root schemas/roots/root-catalog.json \
  --root schemas/roots/root-broken.json \
  --manifest build/inventory.json --strict > build/inventory-report.txt
inv_exit=$?
set -e
tee reports/inventory-report.txt < build/inventory-report.txt
cp build/inventory.json reports/inventory.json
echo "(inventory --strict exit: $inv_exit  -- 1 expected: one dead registration)"
echo

echo "################ 2. OFFLINE REPLAY (catalog rewrite, no network) ################"
for pair in \
  "schemas/roots/root-relative.json instances/valid.json" \
  "schemas/roots/root-catalog.json  instances/valid.json" \
  "schemas/roots/root-relative.json instances/bad-mode.json" \
  "schemas/roots/root-catalog.json  instances/bad-mode.json"; do
  set -- $pair
  echo "---- root $1  x  instance $2 ----"
  set +e
  "$PY" tools/offline_inventory.py --bundle-root . replay \
    --catalog catalog/catalog.json --root "$1" --instance "$2"
  echo "(replay exit: $?)"
  set -e
  echo
done
echo "---- root-broken x instance that exercises the dead ref ----"
set +e
"$PY" tools/offline_inventory.py --bundle-root . replay \
  --catalog catalog/catalog.json \
  --root schemas/roots/root-broken.json --instance instances/broken-ghost.json
echo "(replay exit: $?)"
set -e
echo

echo "################ 3. MATERIALIZE + STOCK check-jsonschema CROSS-CHECK ################"
"$PY" tools/offline_inventory.py --bundle-root . materialize --output build/dist
echo
for pair in \
  "instances/valid.json 0" \
  "instances/bad-mode.json 1" \
  "instances/bad-shape.json 1"; do
  set -- $pair
  echo "---- stock CLI, dist root-relative x $1 (expect exit $2) ----"
  set +e
  ( cd build/dist && "$CJ" --schemafile schemas/roots/root-relative.json "$1" )
  echo "(cli exit: $?)"
  set -e
done
