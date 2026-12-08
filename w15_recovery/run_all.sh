#!/usr/bin/env bash
# W15 end-to-end recovery diagnosis pipeline.
# Rebuilds the deterministic drill case from real Plyvel/LevelDB artifacts,
# seals the evidence, runs the streaming independent readback, repair only on
# disposable clones, the leveldbutil oracle, the memory bound check and the
# three-way reconciliation + self-test.  The sealed original/copies are never
# opened by Plyvel and are hash-verified before and after.
set -euo pipefail

W15_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$W15_DIR/.." && pwd)"
KIT="$W15_DIR/w15kit"
CASE="$W15_DIR/case"
OUT="$CASE/out"
SEALS="$CASE/seals"

if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PYTHON="${W15_PYTHON:-$REPO_ROOT/.venv/bin/python}"
else
  PYTHON="${W15_PYTHON:-python3}"
fi
if [[ -x /usr/bin/python3 ]]; then
  SCAN_PY="${SCAN_PY:-/usr/bin/python3}"
else
  SCAN_PY="${SCAN_PY:-$PYTHON}"
fi
export PYTHONDONTWRITEBYTECODE=1
export SCAN_PY

# Output goes to stdout/stderr.  To keep a log:
#   bash run_all.sh 2>&1 | tee run_all.log
echo "== W15 run_all started $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
echo "W15_DIR=$W15_DIR"
echo "PYTHON(plyvel/build/repair)=$PYTHON"
echo "SCAN_PY(stdlib checker)=$SCAN_PY"

run() { echo; echo "---- $* ----"; ( cd "$KIT" && "$@" ); }

# 1. Build the drill case (real LevelDB strata + confirmation ledger).
run "$PYTHON" build_case.py

# 2. Seal the three protected evidence directories BEFORE any repair.
mkdir -p "$SEALS" "$OUT"
run "$SCAN_PY" integrity.py seal --out "$SEALS/manifest_before.json"

# 3. Standalone file inventories (the original-directory file list evidence).
run "$SCAN_PY" inventory.py "$CASE/original"            --out "$OUT/inventory_original.json"
run "$SCAN_PY" inventory.py "$CASE/copies/pre_compaction"  --out "$OUT/inventory_pre.json"
run "$SCAN_PY" inventory.py "$CASE/copies/post_compaction" --out "$OUT/inventory_post.json"

# 4. Independent streaming physical readback of the sealed directories.
run "$SCAN_PY" raw_scan.py --dir "$CASE/original"                 --versions "$OUT/raw_original_versions.jsonl" --summary "$OUT/raw_original_summary.json"
run "$SCAN_PY" raw_scan.py --dir "$CASE/copies/pre_compaction"    --versions "$OUT/raw_pre_versions.jsonl"      --summary "$OUT/raw_pre_summary.json"
run "$SCAN_PY" raw_scan.py --dir "$CASE/copies/post_compaction"   --versions "$OUT/raw_post_versions.jsonl"     --summary "$OUT/raw_post_summary.json"

# 4b. Capture the "will not open" symptom on clones (sealed dirs stay untouched).
run "$PYTHON" open_probe.py

# 5. Repair ONLY on disposable clones under case/work.
run "$PYTHON" repair_drill.py --src "$CASE/original"              --drill "$CASE/work/drill_original"      --label original          --out "$OUT/repair_original.json"
run "$PYTHON" repair_drill.py --src "$CASE/copies/pre_compaction"  --drill "$CASE/work/drill_pre"          --label pre_compaction    --out "$OUT/repair_pre.json"
run "$PYTHON" repair_drill.py --src "$CASE/copies/post_compaction" --drill "$CASE/work/drill_post"         --label post_compaction   --out "$OUT/repair_post.json"
run "$PYTHON" repair_drill.py --src "$CASE/copies/post_compaction" --drill "$CASE/work/drill_post_repeat"  --label post_compaction_repeat --out "$OUT/repair_post_repeat.json"

# 6. Physical readback of the repaired clones (independent of Plyvel read).
run "$SCAN_PY" raw_scan.py --dir "$CASE/work/drill_original" --versions "$OUT/raw_drill_original_versions.jsonl" --summary "$OUT/raw_drill_original_summary.json"
run "$SCAN_PY" raw_scan.py --dir "$CASE/work/drill_pre"      --versions "$OUT/raw_drill_pre_versions.jsonl"      --summary "$OUT/raw_drill_pre_summary.json"
run "$SCAN_PY" raw_scan.py --dir "$CASE/work/drill_post"     --versions "$OUT/raw_drill_post_versions.jsonl"     --summary "$OUT/raw_drill_post_summary.json"

# 7. Upstream leveldbutil oracle dumps.
run "$SCAN_PY" oracle_dump.py

# 8. Memory bound evidence: ~16 MiB stress scan + aggregate report.
run "$PYTHON" mem_stress.py
run "$SCAN_PY" memory_report.py

# 9. Three-way reconciliation -> classifications + DIAGNOSIS.md.
run "$SCAN_PY" reconcile.py

# 10. Prove the sealed originals are unchanged after the whole exercise.
run "$SCAN_PY" integrity.py verify --seal "$SEALS/manifest_before.json"

# 11. Deterministic self-check (asserts the three-class verdicts and bounds).
run "$SCAN_PY" selftest.py

echo
echo "== W15 pipeline OK =="
echo "Report:   $W15_DIR/DIAGNOSIS.md"
echo "Table:    $OUT/classification_table.md"
echo "JSON:     $OUT/classifications.json"
echo "Memory:   $OUT/memory-report.json"
echo "Seal:     $SEALS/manifest_before.json"
echo "Log:      rerun with 'bash run_all.sh 2>&1 | tee run_all.log' to capture a log"
