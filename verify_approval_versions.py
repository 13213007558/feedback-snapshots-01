#!/usr/bin/env python3
"""根级入口：运行审批两版转换的完整验收场景。

用法（仓库根目录）：
    .venv/bin/python verify_approval_versions.py
"""

from approval_versioning.verify import main

if __name__ == "__main__":
    raise SystemExit(main())
