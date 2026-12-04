"""换班历史补发授权复核场景（基于 pluggy 历史 hook 的本地可运行交付）。

模块划分：
- ``domain``   : 安装变更事件、订阅范围、(事件, 订阅) 回执台账与授权判定，
                 纯政策模块，不依赖 pluggy；
- ``recorder`` : 本地回调记录器（实际处理 / 结果回调 / 新通知 / 生命周期）；
- ``bus``      : pluggy 历史 hook 规格与订阅插件适配器；
- ``report``   : 三类情形对账报告与不变量核对；
- ``scenario`` : 按任务剧本编排的完整时间线，``run_scenario`` 为唯一入口。
"""

from .domain import DeliveryOutcome
from .domain import Disposition
from .domain import InstallEvent
from .domain import Receipt
from .domain import ReceiptLedger
from .domain import Subscription
from .recorder import LocalCallbackRecorder
from .recorder import LogicalClock


__all__ = [
    "DeliveryOutcome",
    "Disposition",
    "InstallEvent",
    "LocalCallbackRecorder",
    "LogicalClock",
    "Receipt",
    "ReceiptLedger",
    "Subscription",
]
