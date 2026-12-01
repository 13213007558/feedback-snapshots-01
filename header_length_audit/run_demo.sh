#!/usr/bin/env bash
# 一键复现“pcapng 按记录头部长度解释”交付：
#   1. 用 dpkt 重新生成 Ethernet / Linux SLL 三态对照夹具与边界补充样本
#   2. 对每份捕获产出按记录 JSON 解释与中文 Markdown
#   3. 汇总两条链路同一连接的头部长度对照
#   4. 用独立重算验证器核对时间/接口/边界（退出码非 0 即失败）
#   5. 运行 unittest 回归
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

if [ -n "${PYTHON:-}" ]; then
  PY="${PYTHON}"
elif [ -x ".venv/bin/python" ]; then
  PY=".venv/bin/python"
else
  PY="python3"
fi
echo "[demo] python: ${PY}"

echo "[demo] 1/5 生成夹具"
"${PY}" -m header_length_audit.cli make-fixtures

echo "[demo] 2/5 审计与 Markdown"
"${PY}" -m header_length_audit.cli audit fixtures/ethernet_headlen.pcapng \
  -o reports/ethernet_headlen.report.json --markdown reports/ethernet_headlen.md
"${PY}" -m header_length_audit.cli audit fixtures/linux_sll_headlen.pcapng \
  -o reports/linux_sll_headlen.report.json --markdown reports/linux_sll_headlen.md
"${PY}" -m header_length_audit.cli audit fixtures/edge_truncations.pcapng \
  -o reports/edge_truncations.report.json --markdown reports/edge_truncations.md

echo "[demo] 3/5 相同连接跨链路对照"
"${PY}" -m header_length_audit.cli compare \
  reports/ethernet_headlen.report.json reports/linux_sll_headlen.report.json \
  -o reports/connection_compare.json

echo "[demo] 4/5 独立重算验证"
"${PY}" -m header_length_audit.cli verify \
  fixtures/ethernet_headlen.pcapng reports/ethernet_headlen.report.json \
  -o reports/verify_ethernet.json
"${PY}" -m header_length_audit.cli verify \
  fixtures/linux_sll_headlen.pcapng reports/linux_sll_headlen.report.json \
  -o reports/verify_sll.json
"${PY}" -m header_length_audit.cli verify \
  fixtures/edge_truncations.pcapng reports/edge_truncations.report.json \
  -o reports/verify_edge.json
"${PY}" - <<'PY'
import json
from pathlib import Path
items = []
ok = True
for name in ("verify_ethernet.json", "verify_sll.json", "verify_edge.json"):
    data = json.loads((Path("reports") / name).read_text(encoding="utf-8"))
    items.append({"file": name, "ok": data["ok"], "summary": data["summary"],
                  "capture_sha256": data["capture_sha256"]})
    ok = ok and data["ok"]
summary = {"schema": "header-length-verification-summary/1", "ok": ok, "results": items}
Path("reports/verification_summary.json").write_text(
    json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("[demo] reports/verification_summary.json ok =", ok)
raise SystemExit(0 if ok else 1)
PY

echo "[demo] 5/5 单元测试"
"${PY}" -m unittest header_length_audit.tests.test_header_audit -v 2>&1 | tee reports/unittest.log

echo "[demo] 全部完成。报告见 reports/，夹具见 fixtures/。"
