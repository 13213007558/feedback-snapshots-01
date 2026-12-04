# 网关操作选定 × 批准版本快照复用（最小 OpenAPI + Flask 演示）

一个很小的本地演示：网关对**同一路径** `/api/widgets/{widget_id}` 上的
`GET getWidget` 与 `PUT updateWidget` 分别登记响应范围；请求鉴定/选路（第一段
中间件）与输出校验（第二段中间件）是两个独立阶段。第二段不复用全局当前配置、
也不重新匹配操作，而是复用第一段在请求准备时冻结的
**实际选定操作 + 批准版本快照**。普通的独立响应校验入口保持不变，现有调用方
可以直接使用。

校验底层使用本仓库的 `openapi_core`（真实 OpenAPI 3.0 schema 校验，错误带
实例路径），Flask 负责中间件装配与 HTTP 演示。

## 目录

```
gateway_demo/
├── contracts/
│   ├── gateway-v1.json          # 批准版本 v1：price_cents 整数分 / updated 布尔
│   └── gateway-v2.json          # 候选版本 v2：price 两位小数字符串 + currency + revision
├── contracts.py                 # 契约加载、OperationSelection 快照、ContractRegistry
├── state.py                     # GatewayConfig（批准版本+切换日志）、令牌/作用域、审计
├── validator.py                 # validate_response（独立入口）/ validate_with_selection（复用快照）
├── app.py                       # Flask 应用：两段中间件、演示视图、/__demo/* 控制端点
├── acceptance.py                 # 77 项端到端验收断言（题目三项验收事实）
├── test_gateway_demo.py          # 同一验收套件的 pytest 包装
└── requirements.txt             # 仅额外需要 flask；openapi_core 用仓库源码
```

## 运行验收（不需要起端口）

在仓库根目录、使用仓库 `.venv`：

```sh
.venv/bin/python gateway_demo/acceptance.py
# 等价：.venv/bin/python -m gateway_demo.acceptance
```

预期结尾：`验收结果：77 通过 / 0 失败` / `ALL ACCEPTANCE CHECKS PASSED`，退出码 0。

pytest 方式（本仓库默认 addopts 带 `--cov` 且未装 pytest-cov，按 `.feedback`
的做法覆盖 addopts 并忽略配置警告）：

```sh
.venv/bin/python -m pytest -q -o addopts= \
  -W ignore::pytest.PytestConfigWarning gateway_demo/test_gateway_demo.py
```

## 启动服务 + 手工 curl

```sh
.venv/bin/python -m gateway_demo.app          # 监听 http://127.0.0.1:8765
```

令牌：`demo-viewer`（`widgets:read`）、`demo-editor`（`widgets:read+write`）。

核心剧本——**请求准备后切换配置**：准备时全局批准版本是 v1，请求头让第一段在
选定并冻结 v1 快照后把全局配置切到 v2；上游在途响应仍是 v1 形态。第二段必须
按冻结的 v1 核对并放行：

```sh
curl -s -D - -o /tmp/c1.json \
  -H 'Authorization: Bearer demo-viewer' \
  -H 'X-Demo-Switch-After-Prepare: v2' \
  -H 'X-Demo-Upstream-Shape: v1' \
  http://127.0.0.1:8765/api/widgets/w-42
# 200，X-Gateway-Validation: ok；body 仍是 {"widget_id":"w-42",...,"price_cents":1999}
```

反证：同一份 v1 响应交给 v2 契约的独立入口核对，会报 `/price`、`/currency`
缺失和 `/price_cents` 多余字段——若第二段错误地回读实时 v2，这个在途请求就会
被误拦。

**核对失败的位置 + 实际发送的响应**（enforce 默认拦截，改发 502 信封）：

```sh
curl -s -H 'Authorization: Bearer demo-viewer' \
  -H 'X-Demo-Upstream-Shape: bad-range' \
  http://127.0.0.1:8765/api/widgets/w-bad-range
# 502 response_contract_violation
# issues[0] = {"location":"/price_cents","message":"-5 is less than the minimum of 0", ...}
# envelope.selection = {operation_id:"getWidget", version:"v1", digest:"<sha256 of gateway-v1.json>"}
```

加 `X-Demo-Validation-Mode: observe` 则原样发送上游的 200 违规响应，只通过
响应头 `X-Gateway-Validation: failed` 和审计记录失败位置。

其他脚本头：`X-Demo-Upstream-Shape: v2|bad-type|missing-field|v2-bad-pattern|unknown-status`
（`unknown-status` 返回未登记的 202，失败位置 `/status`）。

控制/观测端点：

```sh
curl -s http://127.0.0.1:8765/__demo/state     # 当前批准版本 + 切换日志
curl -s http://127.0.0.1:8765/__demo/audit    # 每请求：选定快照、切换事件、
                                               # 上游响应、报告、最终发送响应
curl -s -X POST http://127.0.0.1:8765/__demo/reset
curl -s -X POST http://127.0.0.1:8765/__demo/validate-standalone \
  -H 'Content-Type: application/json' \
  -d '{"contract":"v1","method":"GET","path":"/api/widgets/w-1","status_code":200,
       "body":{"widget_id":"w-1","name":"x","price_cents":-1}}'
```

## 实现要点

- **第一段冻结快照**：`gateway_demo/app.py:115` 的 `prepare_gateway_request`
  完成令牌鉴定后，调用 `ContractRegistry.select_operation`
  （`gateway_demo/contracts.py:139`，用 openapi-core 的 `APICallPathFinder`
  按当前批准版本解析同路径上的实际操作），把不可变的 `OperationSelection`
  （契约文件指纹 + 版本 + `operation` SchemaPath）存入 `flask.g`；随后才执行
  `X-Demo-Switch-After-Prepare` 配置切换（`gateway_demo/app.py:185`）。
- **第二段复用快照**：`gateway_demo/app.py:247` 的 `validate_sent_response`
  只调 `validate_with_selection`（`gateway_demo/validator.py:147`），后者把
  冻结的 `selection.operation` 直接传给响应校验器的核心循环
  `validator._iter_errors(..., operation)`（`gateway_demo/validator.py:133`）。
  库默认的 `iter_errors(request, response)` 会在第二阶段重新
  `_find_path(request)` 并按当前 spec 解析操作——本演示刻意绕开这条“重新
  选择”的路径，保证操作与批准版本都以请求准备时的快照为准。
- **独立入口不变**：`validate_response`（`gateway_demo/validator.py:172`）只依赖
  契约 + 方法/路径 + 状态码 + 响应体，现场解析操作，不碰 Flask/g；HTTP 包装在
  `POST /__demo/validate-standalone`。仓库内 `openapi_core.validate_response`
  等原有入口未做任何修改。
- **失败位置归一化**：openapi_core 的 `ValidationError.details.schema_errors`
  提供实例路径（如 `['price_cents']`），模块将其转成 JSON Pointer 风格位置
  （`/price_cents`），并对 `required`/`additionalProperties` 报在对象层的
  情况从消息补出字段；状态码越界定位 `/status`，空体定位 `/body`。
- **审计区分两个响应**：每条 `response_check` 审计同时记录 `upstream`
  （视图实际产出的状态/体）与 `sent`（中间件最终发给客户端的状态/体），
  因此“实际发送的响应”和“核对失败的位置”都可事后核对。
- 第一段自身的短路响应（401/403/404/400）打 `skip_response_validation` 标记，
  不进入操作响应范围核对，避免网关错误响应被第二段误判。

## 环境说明

- 演示依赖 Python 3.12 与 Flask；`openapi_core` 取自本仓库源码，无需另装。
- 常规新环境：`.venv/bin/pip install -r gateway_demo/requirements.txt`
  （若在仓库内已按 `.feedback/requirements.txt` 装好 openapi-core 依赖即可）。
- 若运行在禁止本地端口绑定的沙箱中，`python -m gateway_demo.app` 会在
  `bind` 时得到 `Operation not permitted`；这不影响验收脚本——它通过
  Flask `test_client` 走完整 WSGI 栈，不监听端口。需要真实起服时，在沙箱
  设置中允许 `sandbox.network.allowLocalBinding` 后重跑上述命令即可。
