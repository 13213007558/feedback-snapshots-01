"""审批数据两版格式的领域模型与线格式契约。

背景
----
审批数据从旧的**单层 JSON**（v1，键名是历史 camel/业务命名）升级为
**分段归档格式**（v2，``format/version`` 信封 + ``header/people/assessment/
decisions`` 四个段）。服务在过渡期内同时收发两版。

本模块定义三类类型，它们在同一个 cattrs ``Converter`` 环境里并存：

* 公开 DTO（attrs）： :class:`Approval` / :class:`Approver` /
  :class:`RiskAssessment` —— 服务内部与对外 API 使用的唯一规范对象。
* 旧版线契约（TypedDict）： :class:`ApprovalLegacy` —— 仅用于文档与校验，
  实际键由 v1 的生成式 hook 规则产出。
* 归档版线契约（TypedDict）： :class:`ApprovalArchive` 及各 ``*Segment``、
  :class:`ApproverRecord` —— v2 分段归档的结构契约，由 cattrs 的 TypedDict
  生成式 hook 处理。

三个关键语义点
--------------
1. :attr:`Approval.risk` 是**旧版省略的嵌套字段**：v1 规则 ``omit`` 它，
   旧 JSON 里根本没有这个键；读回时回落 attrs 默认值 ``None``。
2. :attr:`Approval.note` 的默认值是哨兵 :data:`UNSET`，于是
   “键缺失”读回 ``UNSET``，而“显式 null”读回 ``None`` —— 缺项与显式空值
   是两种可区分的语义。样例对象把 ``note`` 显式设为 ``None``。
3. :attr:`Approval.submitted_at` 是**注册了自定义转换的字段**：共享
   Converter 上为 ``datetime`` 注册了紧凑 UTC 字符串 hook
   （``2026-11-30T09:05:30Z``），两版都走同一注册。

另外，数组元素 attrs 类 :class:`Approver` 与归档 TypedDict
:class:`ApproverRecord` **共用局部字段名** ``person_id / name / role /
badge``，但两版的线键映射不同（v1 改名为历史键，v2 保留局部名）。
"""

from __future__ import annotations

from datetime import datetime
from typing import NotRequired, TypedDict

import attrs

ARCHIVE_FORMAT = "approval-archive"
ARCHIVE_VERSION = 2
LEGACY_VERSION = 1

V1 = "v1"
V2 = "v2"


class _UnsetType:
    """哨兵类型：表示线格式中该字段缺项（区别于显式 ``null``）。"""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNSET"

    def __bool__(self) -> bool:
        return False


#: 读侧“键缺失”标记；显式空值用 ``None``。
UNSET = _UnsetType()


@attrs.define
class Approver:
    """审批人数组中的元素（公开 DTO）。

    局部字段名与 :class:`ApproverRecord` TypedDict 完全相同，
    但 v1/v2 各自的生成规则可以给出不同的线键。
    """

    person_id: str
    name: str
    role: str
    badge: str | None = None


@attrs.define
class RiskAssessment:
    """嵌套风险评估；旧版单层格式不携带该结构。"""

    level: str
    score: int
    factors: tuple[str, ...] = ()


@attrs.define
class Approval:
    """公开审批 DTO —— 两个线格式共同描述的同一个对象。"""

    approval_id: str
    title: str
    status: str
    approvers: list[Approver]
    submitted_at: datetime
    risk: RiskAssessment | None = None
    #: 默认 ``UNSET`` 表示缺项；样例中显式传 ``None`` 表示一条显式空值。
    note: str | None = UNSET  # type: ignore[assignment]


class ApproverRecord(TypedDict):
    """v2 ``people`` 段中的审批人记录（TypedDict 线模型）。

    与 attrs :class:`Approver` 共用局部字段名；``badge`` 在归档里可选。
    """

    person_id: str
    name: str
    role: str
    badge: NotRequired[str | None]


class HeaderSegment(TypedDict):
    """归档 ``header`` 段：单据标识与自定义转换的时间字段。"""

    approval_id: str
    title: str
    status: str
    submitted_at: datetime


class PeopleSegment(TypedDict):
    """归档 ``people`` 段：审批人数组（TypedDict 记录）。"""

    approvers: list[ApproverRecord]


class AssessmentSegment(TypedDict):
    """归档 ``assessment`` 段：旧版省略的嵌套风险字段所在。"""

    risk: RiskAssessment


class DecisionSegment(TypedDict):
    """归档 ``decisions`` 段：审批附言；缺键与显式 null 语义不同。"""

    note: NotRequired[str | None]


class ApprovalArchive(TypedDict):
    """v2 分段归档信封（归档版根类型）。"""

    format: str
    version: int
    header: HeaderSegment
    people: PeopleSegment
    assessment: AssessmentSegment
    decisions: DecisionSegment


class ApprovalLegacy(TypedDict):
    """v1 旧单层 JSON 契约（仅作文档/校验用途）。

    注意没有 ``risk`` 键 —— 旧版在结构上就省略了该嵌套字段。
    """

    approvalId: str
    subject: str
    state: str
    approvers: list[dict[str, object]]
    submittedAt: str
    comment: str | None


def sample_approval() -> Approval:
    """构造验收场景使用的同一个对象。

    覆盖三个必备要素：
    * ``risk`` 是旧版省略的嵌套字段（非空）；
    * ``note=None`` 是一条显式空值；
    * ``submitted_at`` 走注册的自定义 datetime 转换。
    """

    from datetime import timezone

    return Approval(
        approval_id="AP-2026-1130-007",
        title="年度预算外采购审批",
        status="approved",
        approvers=[
            Approver(person_id="u-1001", name="林岚", role="chair", badge="合规主审"),
            Approver(person_id="u-1002", name="陈默", role="member", badge=None),
        ],
        submitted_at=datetime(2026, 11, 30, 9, 5, 30, tzinfo=timezone.utc),
        risk=RiskAssessment(
            level="high",
            score=82,
            factors=("金额超阈值", "跨部门会签"),
        ),
        note=None,
    )
