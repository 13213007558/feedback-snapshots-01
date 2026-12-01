"""pcapng 按记录头部长度解释工具包。

面向事件分析后端的离线比对场景：

* :mod:`header_length_audit.pcapng_index` 以标准库独立遍历 pcapng 块，
  保留全部接口（IDB）与每条记录的时间戳、接口编号、捕获长度与线上声明长度；
* :mod:`header_length_audit.boundaries` 只依据实际存在的字节做严格边界走查，
  区分“已证明的头部边界 / 截取位置 / 无法判断的内容”；
* :mod:`header_length_audit.explain` 产出按记录的 JSON 解释与是否可纳入
  头部展开统计的判定，并汇总相同连接在不同链路对照中的头部长度；
* :mod:`header_length_audit.make_fixtures` 用 dpkt 构造本地小型
  Ethernet / Linux SLL 对照样本；
* :mod:`header_length_audit.verify` 从原始捕获独立重算时间、接口与边界，
  与报告逐项核对。
"""

from .explain import audit_file, build_connection_compare, render_markdown
from .pcapng_index import read_capture
from .verify import verify_report

__all__ = [
    "audit_file",
    "build_connection_compare",
    "render_markdown",
    "read_capture",
    "verify_report",
]

__version__ = "1.0.0"
