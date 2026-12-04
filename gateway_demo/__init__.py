"""很小的本地 OpenAPI + Flask 网关演示。

场景：同一路径 /api/widgets/{widget_id} 上的 GET/PUT 各自登记响应范围；
请求鉴定/操作选择（第一段中间件）冻结“实际选定的操作 + 批准版本”快照，
输出校验（第二段中间件）复用该快照；另有不依赖 Flask/g 的独立校验入口。
"""

__all__ = ["app", "acceptance", "contracts", "state", "validator"]
