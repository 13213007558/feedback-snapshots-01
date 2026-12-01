"""审批数据两版格式（旧单层 JSON / 新分段归档）的版本化双向转换接入。

公开入口：

* :func:`build_codec` —— 构建持有单一 cattrs Converter 的版本化 codec；
* :class:`VersionedApprovalCodec` —— ``dump/load`` 两版双向转换与缓存取证；
* :mod:`approval_versioning.verify` —— 任务验收场景与断言报告。

模型与线契约见 :mod:`approval_versioning.models`。
"""

from __future__ import annotations

from .codec import (
    SEGMENT_LEAVES,
    V1LegacyWire,
    V2ArchiveWire,
    VersionedApprovalCodec,
    build_codec,
    dump_datetime_wire,
    structure_datetime_wire,
)
from .models import (
    ARCHIVE_FORMAT,
    ARCHIVE_VERSION,
    LEGACY_VERSION,
    UNSET,
    Approval,
    ApprovalArchive,
    ApprovalLegacy,
    Approver,
    ApproverRecord,
    AssessmentSegment,
    DecisionSegment,
    HeaderSegment,
    PeopleSegment,
    RiskAssessment,
    sample_approval,
)

__all__ = [
    "VersionedApprovalCodec",
    "build_codec",
    "SEGMENT_LEAVES",
    "V1LegacyWire",
    "V2ArchiveWire",
    "dump_datetime_wire",
    "structure_datetime_wire",
    "ARCHIVE_FORMAT",
    "ARCHIVE_VERSION",
    "LEGACY_VERSION",
    "UNSET",
    "Approval",
    "ApprovalArchive",
    "ApprovalLegacy",
    "Approver",
    "ApproverRecord",
    "HeaderSegment",
    "PeopleSegment",
    "AssessmentSegment",
    "DecisionSegment",
    "RiskAssessment",
    "sample_approval",
]
