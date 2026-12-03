"""两条调查时间线合并前的可复算时间戳原型。

转换入口直接使用 ``dissect.util.ts`` 的：

- ``wintimestamp``：Windows ``FILETIME``（纪元 1601-01-01 UTC，100 ns tick）
- ``cocoatimestamp``：Apple ``NSDate`` / Cocoa（纪元 2001-01-01 UTC，秒 double）

界面展示仍使用这两个入口返回的标准库 ``datetime``；本包额外保存纪元、原值、
转换精度与来源精度区间，用于合并前的判序与相交分析。
"""

from __future__ import annotations

from .engine import run_review
from .evidence import load_evidence

__all__ = ["load_evidence", "run_review"]
