"""授权范围、签收回执与补发判定的领域核心。

本模块刻意不导入 pluggy：授权复核是应用层政策，pluggy 只负责历史 hook 的
记忆与重放传输。核心不变量：

1. 回执主键是 ``(event_id, subscription_id)``——回执同时绑定事件与订阅，
   跨订阅不得互相去重；
2. 订阅范围 = 可读部门集合 + 接任时间；事件部门可读且发生时间不早于接任
   时间，才属于该订阅的合法范围；
3. 判定使用事件当前状态（空档撤回会原地改写事件状态）与订阅当前范围，
   而不是补发开始时的陈旧快照。
"""

from __future__ import annotations

from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from enum import Enum


class EventStatus(str, Enum):
    ACTIVE = "active"
    WITHDRAWN = "withdrawn"


class EventKind(str, Enum):
    HISTORICAL = "historical"
    NEW = "new"


class Action(str, Enum):
    DELIVER = "deliver"
    SKIP = "skip"


class Disposition(str, Enum):
    """结果回调里可观测的处置代码（报告三类情形的机器可读标签）。"""

    DELIVER_INITIAL = "deliver_initial"
    DELIVER_PENDING_RESUME = "deliver_pending_after_interruption"
    DELIVER_FIRST = "deliver_first_time"
    DELIVER_FIRST_WITH_OTHER_RECEIPT = "deliver_first_with_other_receipt"
    LIVE_DELIVERED = "live_delivered"
    SKIP_ALREADY_SIGNED_SELF = "skip_already_signed_self"
    SKIP_OUT_OF_SCOPE_CURRENT = "skip_out_of_scope_current"
    SKIP_WITHDRAWN = "skip_withdrawn"


# 报告中要求区分的三种情形的中文标签。
CATEGORY_OUT_OF_SCOPE = "按当前范围不补发"
CATEGORY_PENDING = "因上次中断仍待处理"
CATEGORY_OTHER_HANDLED = "另一订阅已处理"
CATEGORY_SELF_SIGNED = "本订阅已签收（重接跳过）"
CATEGORY_WITHDRAWN = "已撤回记录（不补发）"
CATEGORY_FIRST = "新订阅首次送达"
CATEGORY_INITIAL = "旧值班初次补发"
CATEGORY_LIVE = "普通新事件按当前范围分发"


@dataclass
class InstallEvent:
    """一条安装变更记录。

    事件对象以可变句柄形式放进 pluggy 历史调用的 kwargs；空档撤回时原地
    改写 ``status``，这样之后对新接入/重接插件的历史重放能读到当前状态，
    不会把已撤回记录再发出去。
    """

    event_id: str
    department: str
    occurred_at: datetime
    title: str
    kind: EventKind = EventKind.HISTORICAL
    status: EventStatus = EventStatus.ACTIVE
    withdrawn_at: datetime | None = None
    withdraw_reason: str | None = None

    def withdraw(self, at: datetime, reason: str) -> None:
        self.status = EventStatus.WITHDRAWN
        self.withdrawn_at = at
        self.withdraw_reason = reason

    @property
    def is_withdrawn(self) -> bool:
        return self.status is EventStatus.WITHDRAWN

    def to_dict(self) -> dict[str, object]:
        kind = self.kind.value if isinstance(self.kind, EventKind) else str(self.kind)
        status = (
            self.status.value
            if isinstance(self.status, EventStatus)
            else str(self.status)
        )
        withdrawn_at = self.withdrawn_at.isoformat() if self.withdrawn_at else None
        return {
            "event_id": self.event_id,
            "department": self.department,
            "occurred_at": self.occurred_at.isoformat(),
            "title": self.title,
            "kind": kind,
            "status": status,
            "withdrawn_at": withdrawn_at,
            "withdraw_reason": self.withdraw_reason,
        }


@dataclass(frozen=True)
class Subscription:
    """一个合法订阅。

    ``subscription_id`` 是跨断连保持的稳定身份（旧值班“原身份”重连复用），
    同时作为 pluggy 注册名与回执的订阅键；``departments`` / ``takeover_at``
    共同定义其可读范围（可读部门与接任时间各不相同）。
    """

    subscription_id: str
    display_name: str
    departments: frozenset[str]
    takeover_at: datetime
    role: str

    def covers(self, event: InstallEvent) -> tuple[bool, str]:
        """返回事件是否在当前订阅范围内，以及（不）命中的原因。"""

        if event.department not in self.departments:
            return False, (
                f"部门 {event.department!r} 不在可读部门 {sorted(self.departments)} 内"
            )
        if event.occurred_at < self.takeover_at:
            return False, (
                f"发生时间 {event.occurred_at:%H:%M} 早于接任时间 "
                f"{self.takeover_at:%H:%M}"
            )
        return True, "部门与接任时间均命中当前范围"

    def scope_snapshot(self) -> dict[str, object]:
        return {
            "departments": sorted(self.departments),
            "takeover_at": self.takeover_at.isoformat(),
        }


@dataclass(frozen=True)
class Receipt:
    """历史处理回执：绑定到具体事件与具体订阅，并快照签收时的授权范围。"""

    event_id: str
    subscription_id: str
    signed_at: datetime
    attempt: int
    scope_departments: tuple[str, ...]
    scope_takeover_at: datetime
    result: str = "processed"

    @property
    def key(self) -> tuple[str, str]:
        return self.event_id, self.subscription_id

    def to_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "subscription_id": self.subscription_id,
            "signed_at": self.signed_at.isoformat(),
            "attempt": self.attempt,
            "scope_departments": list(self.scope_departments),
            "scope_takeover_at": self.scope_takeover_at.isoformat(),
            "result": self.result,
            "receipt_key": f"{self.event_id}#{self.subscription_id}",
        }


class ReceiptLedger:
    """``(event_id, subscription_id) -> Receipt`` 的本地签收台账。"""

    def __init__(self) -> None:
        self._receipts: dict[tuple[str, str], Receipt] = {}

    @staticmethod
    def key(event_id: str, subscription_id: str) -> tuple[str, str]:
        return event_id, subscription_id

    def has(self, event_id: str, subscription_id: str) -> bool:
        return self.key(event_id, subscription_id) in self._receipts

    def get(self, event_id: str, subscription_id: str) -> Receipt | None:
        return self._receipts.get(self.key(event_id, subscription_id))

    def sign(self, receipt: Receipt) -> Receipt:
        """签收；同一 (事件,订阅) 已存在时返回原回执，保证幂等。"""

        existing = self._receipts.get(receipt.key)
        if existing is not None:
            return existing
        self._receipts[receipt.key] = receipt
        return receipt

    def receipts_for_event(self, event_id: str) -> list[Receipt]:
        return [r for r in self._receipts.values() if r.event_id == event_id]

    def receipts_for_subscription(self, subscription_id: str) -> list[Receipt]:
        return [
            r for r in self._receipts.values() if r.subscription_id == subscription_id
        ]

    def all(self) -> list[Receipt]:
        return sorted(
            self._receipts.values(),
            key=lambda r: (r.signed_at, r.event_id, r.subscription_id),
        )

    def __len__(self) -> int:
        return len(self._receipts)


@dataclass(frozen=True)
class Decision:
    """一次 (记录, 订阅) 授权复核的纯判定结果。"""

    action: Action
    code: Disposition
    category: str
    reason: str
    event_id: str
    subscription_id: str
    cross_subscriptions: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, object]:
        return {
            "action": self.action.value,
            "code": self.code.value,
            "category": self.category,
            "reason": self.reason,
            "event_id": self.event_id,
            "subscription_id": self.subscription_id,
            "cross_subscriptions": list(self.cross_subscriptions),
        }


def evaluate(
    event: InstallEvent,
    subscription: Subscription,
    ledger: ReceiptLedger,
) -> Decision:
    """按“事件当前状态 + 订阅当前范围 + 绑定回执”决定一条记录的处置。

    判定顺序即补发前授权复核顺序：先看撤回，再看当前范围，再看本订阅
    已签收回执；都通过才允许交付。其他订阅的回执只作为“另一订阅已处理”
    的标记，绝不构成对本订阅的去重依据。
    """

    event_id = event.event_id
    sub_id = subscription.subscription_id

    if event.is_withdrawn:
        return Decision(
            action=Action.SKIP,
            code=Disposition.SKIP_WITHDRAWN,
            category=CATEGORY_WITHDRAWN,
            reason=(
                f"记录已于空档撤回（{event.withdraw_reason or '无原因'}），"
                "撤回后任何重放都不再发送"
            ),
            event_id=event_id,
            subscription_id=sub_id,
        )

    in_scope, scope_reason = subscription.covers(event)
    if not in_scope:
        return Decision(
            action=Action.SKIP,
            code=Disposition.SKIP_OUT_OF_SCOPE_CURRENT,
            category=CATEGORY_OUT_OF_SCOPE,
            reason=f"按订阅 {sub_id} 当前范围复核：{scope_reason}",
            event_id=event_id,
            subscription_id=sub_id,
        )

    if ledger.has(event_id, sub_id):
        receipt = ledger.get(event_id, sub_id)
        return Decision(
            action=Action.SKIP,
            code=Disposition.SKIP_ALREADY_SIGNED_SELF,
            category=CATEGORY_SELF_SIGNED,
            reason=(
                f"回执 {event_id}#{sub_id} 已在 "
                f"{receipt.signed_at.isoformat() if receipt else '?'} 签收，"
                "原身份重接不重复处理"
            ),
            event_id=event_id,
            subscription_id=sub_id,
        )

    cross = tuple(
        sorted(
            r.subscription_id
            for r in ledger.receipts_for_event(event_id)
            if r.subscription_id != sub_id
        )
    )
    return Decision(
        action=Action.DELIVER,
        code=Disposition.DELIVER_FIRST,
        category=CATEGORY_FIRST,
        reason="通过当前范围复核且本订阅尚无绑定回执，允许首次/续补送达",
        event_id=event_id,
        subscription_id=sub_id,
        cross_subscriptions=cross,
    )


@dataclass(frozen=True)
class DeliveryOutcome:
    """pluggy 历史钩子每个 impl 的返回值，也是 ``result_callback`` 收到的结果。

    结果自带事件与订阅身份，使全局结果回调无需依赖调用顺序即可对账。
    """

    event_id: str
    subscription_id: str
    session: str
    event_kind: str
    action: str
    code: str
    category: str
    reason: str
    receipt_key: str | None
    attempt: int | None
    cross_subscriptions: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "subscription_id": self.subscription_id,
            "session": self.session,
            "event_kind": self.event_kind,
            "action": self.action,
            "code": self.code,
            "category": self.category,
            "reason": self.reason,
            "receipt_key": self.receipt_key,
            "attempt": self.attempt,
            "cross_subscriptions": list(self.cross_subscriptions),
        }
