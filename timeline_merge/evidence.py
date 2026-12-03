"""证据数据加载与输入完整性哈希。

案例数据冻结在 ``evidence/evidence.json``，NSDate 对象引用夹具在
``evidence/nsdate_reference.plist``（二进制 NSKeyedArchiver）。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_EVIDENCE = REPO_ROOT / "evidence" / "evidence.json"
DEFAULT_CHECKLIST_DIR = REPO_ROOT / "review"


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of ``path``."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_evidence(path: str | Path = DEFAULT_EVIDENCE) -> dict[str, Any]:
    """Load the frozen evidence JSON."""
    evidence_path = Path(path)
    with evidence_path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def resolve_plist_path(evidence: dict[str, Any], evidence_path: Path) -> Path:
    """Resolve the plist path recorded in the evidence, relative to the evidence file or repo root."""
    recorded = Path(evidence["plist_path"])
    if recorded.is_absolute():
        return recorded
    relative_to_evidence = evidence_path.parent / recorded
    if relative_to_evidence.exists():
        return relative_to_evidence
    return REPO_ROOT / recorded
