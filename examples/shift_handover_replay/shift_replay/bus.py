"""pluggy 历史 hook 总线与订阅插件适配器。

这里是场景与 pluggy 公共 API 的唯一接触面：

- ``InstallChangeSpec.on_install_change`` 用 ``@hookspec(historic=True)``
  声明为历史钩子：``call_historic`` 的每次调用都会被 memorize，并立即分发给
  当前 impl；之后新注册的插件会在 ``PluginManager.register`` 中收到全部历史
  调用的顺序重放（见 ``HookCaller._maybe_apply_history``）；
- ``SubscriptionPlugin`` 是一个合法订阅对应的 pluggy 插件，hookimpl 内部
  执行应用层授权复核（``domain.evaluate``）、实际处理、(事件,订阅) 回执
  签收与本地回调，返回 ``DeliveryOutcome`` 供 ``result_callback`` 对账。

注意：历史钩子不允许 hookwrapper/wrapper，因此“结果回调”走
``call_historic(result_callback=...)`` 这一 pluggy 原生机制。
"""

from __future__ import annotations

from .domain import Action
from .domain import DeliveryOutcome
from .domain import Disposition
from .domain import evaluate
from .domain import EventKind
from .domain import InstallEvent
from .domain import Receipt
from .domain import ReceiptLedger
from .domain import Subscription
from .recorder import LocalCallbackRecorder
import pluggy


PROJECT_NAME = "install_shift_handover"
hookspec = pluggy.HookspecMarker(PROJECT_NAME)
hookimpl = pluggy.HookimplMarker(PROJECT_NAME)


class OrdinaryFault(RuntimeError):
    """剧本规定的“一次普通故障”：可预期的处理失败，进程不退出。"""


class InstallChangeSpec:
    """安装变更钩子规格（历史钩子）。"""

    @hookspec(historic=True)
    def on_install_change(self, event: InstallEvent) -> DeliveryOutcome | None:
        """投递一条安装变更；历史调用会重放给后续注册的订阅插件。"""


def build_plugin_manager() -> pluggy.PluginManager:
    manager = pluggy.PluginManager(PROJECT_NAME)
    manager.add_hookspecs(InstallChangeSpec)
    return manager


class SubscriptionPlugin:
    """一个订阅身份对应的 pluggy 插件实例。

    旧值班断连后以同一 ``subscription_id`` 新建本类实例重新注册（原身份），
    回执台账与回调记录器在实例间共享，因此重连能认出已签收项。
    """

    def __init__(
        self,
        subscription: Subscription,
        ledger: ReceiptLedger,
        recorder: LocalCallbackRecorder,
        *,
        session: str,
        fault_event_ids: set[str] | None = None,
    ) -> None:
        self.subscription = subscription
        self.ledger = ledger
        self.recorder = recorder
        self.session = session
        self._faults_remaining = {
            event_id: 1 for event_id in (fault_event_ids or set())
        }
        self._handle_attempts = 0

    @hookimpl
    def on_install_change(self, event: InstallEvent) -> DeliveryOutcome:
        decision = evaluate(event, self.subscription, self.ledger)
        sub_id = self.subscription.subscription_id
        event_kind = (
            event.kind.value if isinstance(event.kind, EventKind) else str(event.kind)
        )

        if decision.action is Action.SKIP:
            return DeliveryOutcome(
                event_id=event.event_id,
                subscription_id=sub_id,
                session=self.session,
                event_kind=event_kind,
                action=Action.SKIP.value,
                code=decision.code.value,
                category=decision.category,
                reason=decision.reason,
                receipt_key=None,
                attempt=None,
                cross_subscriptions=decision.cross_subscriptions,
            )

        # 允许交付：先记录“实际处理开始”，再执行可能失败的本地业务动作。
        self._handle_attempts += 1
        attempt = self._handle_attempts
        self.recorder.record_processing(
            subscription_id=sub_id,
            session=self.session,
            event_id=event.event_id,
            department=event.department,
            event_kind=event_kind,
            attempt=attempt,
            status="started",
        )

        if self._faults_remaining.get(event.event_id, 0) > 0:
            self._faults_remaining[event.event_id] -= 1
            error = (
                f"普通故障：{self.session} 处理 {event.event_id} 时"
                "下游回调失败（模拟一次性故障）"
            )
            self.recorder.record_processing(
                subscription_id=sub_id,
                session=self.session,
                event_id=event.event_id,
                department=event.department,
                event_kind=event_kind,
                attempt=attempt,
                status="failed",
                error=error,
            )
            raise OrdinaryFault(error)

        # 实际处理成功：写入绑定 (事件, 订阅) 并快照签收时范围的回执。
        signed_at = self.recorder.clock.stamp()
        receipt = self.ledger.sign(
            Receipt(
                event_id=event.event_id,
                subscription_id=sub_id,
                signed_at=signed_at,
                attempt=attempt,
                scope_departments=tuple(sorted(self.subscription.departments)),
                scope_takeover_at=self.subscription.takeover_at,
            )
        )
        self.recorder.record_processing(
            subscription_id=sub_id,
            session=self.session,
            event_id=event.event_id,
            department=event.department,
            event_kind=event_kind,
            attempt=attempt,
            status="signed",
            receipt_key=receipt.key and f"{receipt.event_id}#{receipt.subscription_id}",
        )

        # 普通新事件：额外产生“订阅收到新通知”的本地回调。
        if event_kind == EventKind.NEW.value:
            _, basis = self.subscription.covers(event)
            self.recorder.record_notification(
                subscription_id=sub_id,
                session=self.session,
                event_id=event.event_id,
                department=event.department,
                title=event.title,
                delivered_at=signed_at.isoformat(),
                scope_basis=basis,
            )

        code, category = self._delivery_classification(
            event_kind, decision.cross_subscriptions
        )
        return DeliveryOutcome(
            event_id=event.event_id,
            subscription_id=sub_id,
            session=self.session,
            event_kind=event_kind,
            action=Action.DELIVER.value,
            code=code.value,
            category=category,
            reason=decision.reason,
            receipt_key=f"{event.event_id}#{sub_id}",
            attempt=attempt,
            cross_subscriptions=decision.cross_subscriptions,
        )

    def _delivery_classification(
        self,
        event_kind: str,
        cross: tuple[str, ...],
    ) -> tuple[Disposition, str]:
        if event_kind == EventKind.NEW.value:
            return Disposition.LIVE_DELIVERED, "普通新事件按各自当前范围分发"
        if self.session == "alpha-initial":
            return Disposition.DELIVER_INITIAL, "旧值班插件初次历史补发并签收"
        if self.session == "alpha-reconnect":
            return (
                Disposition.DELIVER_PENDING_RESUME,
                "因上次中断仍待处理：原身份重接后续补并签收",
            )
        if self.session == "bravo-join":
            if cross:
                return (
                    Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT,
                    "另一订阅已处理（回执绑定事件+订阅），本订阅仍首次送达",
                )
            return Disposition.DELIVER_FIRST, "新订阅按自身范围首次送达"
        return Disposition.DELIVER_FIRST, "首次送达"
