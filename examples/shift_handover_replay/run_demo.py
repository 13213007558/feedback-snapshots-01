#!/usr/bin/env python3
"""换班历史补发授权复核场景的本地演示入口。

用法（仓库根目录）：

    .venv/bin/python examples/shift_handover_replay/run_demo.py

运行后在 ``examples/shift_handover_replay/artifacts/`` 写出：
- ``shift_handover_report.md``   中文对账报告（三类情形 + 回调明细 + 核对）
- ``shift_handover_report.json`` 结构化报告数据
- ``callback_*.jsonl``            实际处理 / 结果回调 / 新通知 / 生命周期流水
"""

from __future__ import annotations

from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from shift_replay.scenario import run_scenario  # noqa: E402


def main() -> int:
    artifacts = HERE / "artifacts"
    result = run_scenario(artifacts_dir=artifacts)
    report = result.report_data

    print(report["markdown"])
    print("\n=== 产物已写入 ===")
    for name, path in (result.artifact_paths or {}).items():
        print(f"- {name}: {path}")

    failed_checks = [c for c in report["checks"] if not c["ok"]]
    passed = len(report["checks"]) - len(failed_checks)
    print(f"\n核对项：{passed}/{len(report['checks'])} 通过")
    return 1 if failed_checks else 0


if __name__ == "__main__":
    raise SystemExit(main())
