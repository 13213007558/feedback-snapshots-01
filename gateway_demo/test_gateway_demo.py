"""pytest 包装：把 gateway_demo/acceptance.py 的 77 项端到端断言作为一个测试。

仓库默认 addopts 带 --cov（环境未装 pytest-cov），可按 .feedback 的方式覆盖：

    .venv/bin/python -m pytest -q -o addopts= gateway_demo/test_gateway_demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gateway_demo.acceptance import main  # noqa: E402


def test_gateway_demo_acceptance_suite() -> None:
    assert main() == 0
