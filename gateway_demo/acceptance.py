"""端到端验收脚本（无需 pytest，直接运行）：

    .venv/bin/python gateway_demo/acceptance.py
    # 或在仓库根：.venv/bin/python -m gateway_demo.acceptance

覆盖题目要求：
1. 普通独立响应校验入口仍可直接使用（含 HTTP 包装端点）；
2. 同一路径不同操作（GET getWidget / PUT updateWidget）各自的响应范围、
   令牌鉴定与按选定操作的作用域核对；
3. 至少一次“请求准备后切换配置”：准备阶段冻结 v1 快照，途中全局批准切到 v2，
   第二段仍按 v1 选定操作核对，并核对实际发出的响应；
4. 核对失败的精确位置（/price_cents、/price、/status）以及 enforce/observe
   两种模式下“上游实际响应”与“网关实际发送响应”的区别。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import openapi_core  # noqa: E402
from jsonschema_path import SchemaPath  # noqa: E402
from werkzeug.wrappers import Request as WerkzeugRequest  # noqa: E402
from werkzeug.wrappers import Response as WerkzeugResponse  # noqa: E402

from gateway_demo.app import create_app  # noqa: E402
from gateway_demo.validator import validate_response  # noqa: E402
from openapi_core.contrib.werkzeug.requests import (  # noqa: E402
    WerkzeugOpenAPIRequest,
)
from openapi_core.contrib.werkzeug.responses import (  # noqa: E402
    WerkzeugOpenAPIResponse,
)


class Acceptance:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.failures: list[str] = []
        self._section = ""

    def section(self, title: str) -> None:
        self._section = title
        print(f"\n== {title} ==")

    def check(self, name: str, condition: bool, detail: str = "") -> None:
        if condition:
            self.passed += 1
            print(f"  PASS  {name}")
        else:
            self.failed += 1
            self.failures.append(f"[{self._section}] {name} {detail}")
            print(f"  FAIL  {name}  {detail}")

    def expect(self, name: str, actual: Any, expected: Any) -> None:
        ok = actual == expected
        self.check(name, ok, f"expected={expected!r} actual={actual!r}")

    def summary(self) -> int:
        print("\n" + "=" * 72)
        print(f"验收结果：{self.passed} 通过 / {self.failed} 失败")
        for failure in self.failures:
            print(f"  - {failure}")
        if self.failed == 0:
            print("ALL ACCEPTANCE CHECKS PASSED")
        return 1 if self.failed else 0


def issue_locations(report: dict[str, Any]) -> list[str]:
    return [issue["location"] for issue in report.get("issues", [])]


def main() -> int:
    acc = Acceptance()

    # ------------------------------------------------------------------
    # 0. 普通独立响应校验入口（不经过 Flask / g / 中间件）
    # ------------------------------------------------------------------
    acc.section("0. 独立响应校验入口（现有调用方式保持可用）")

    v1_valid = {"widget_id": "w-1", "name": "好部件", "price_cents": 1999}
    report_ok = validate_response("v1", "GET", "/api/widgets/w-1", 200, v1_valid)
    acc.check("独立入口校验合法 v1 响应 -> ok", report_ok.ok, str(report_ok.to_dict()))

    report_bad = validate_response(
        "v1", "GET", "/api/widgets/w-1", 200,
        {"widget_id": "w-1", "name": "坏部件", "price_cents": -5},
    )
    acc.check("独立入口抓到 v1 数值越界", not report_bad.ok)
    acc.expect("失败位置定位到 /price_cents", issue_locations(report_bad.to_dict()), ["/price_cents"])
    acc.check(
        "失败消息包含 minimum 约束",
        "minimum" in report_bad.issues[0].message,
        report_bad.issues[0].message,
    )

    # 反事实：同一份 v1 形态响应交给 v2 契约，会在新字段上失败
    report_v2_on_v1 = validate_response("v2", "GET", "/api/widgets/w-1", 200, v1_valid)
    locations_v2 = issue_locations(report_v2_on_v1.to_dict())
    acc.check("v2 契约核对 v1 形态必然失败（证明版本不能事后重选）", not report_v2_on_v1.ok)
    acc.check(
        "v2 失败位置覆盖 /price 与 /currency",
        "/price" in locations_v2 and "/currency" in locations_v2,
        str(locations_v2),
    )

    # openapi_core 原生独立入口（现有调用方）保持可用：它仍按请求重新解析操作，
    # 与演示新增的“快照复用”路径互不影响，库代码未做任何修改。
    contract_v1_path = Path(__file__).resolve().parent / "contracts" / "gateway-v1.json"
    spec_path = SchemaPath.from_dict(json.loads(contract_v1_path.read_text(encoding="utf-8")))
    native_request = WerkzeugOpenAPIRequest(
        WerkzeugRequest.from_values(
            method="GET", path="/api/widgets/w-1", base_url="http://gateway.local/"
        )
    )
    native_valid_response = WerkzeugOpenAPIResponse(
        WerkzeugResponse(json.dumps(v1_valid), status=200, content_type="application/json")
    )
    native_error = ""
    try:
        openapi_core.validate_response(native_request, native_valid_response, spec_path)
    except Exception as exc:  # noqa: BLE001
        native_error = f"{type(exc).__name__}: {exc}"
    acc.check("openapi_core 原生 validate_response 合法响应不抛错", native_error == "", native_error)

    native_bad_response = WerkzeugOpenAPIResponse(
        WerkzeugResponse(
            json.dumps({"widget_id": "w-1", "name": "坏部件", "price_cents": -5}),
            status=200,
            content_type="application/json",
        )
    )
    native_locations: list[str] = []
    try:
        openapi_core.validate_response(native_request, native_bad_response, spec_path)
    except Exception as exc:  # noqa: BLE001
        schema_errors = getattr(exc, "details", {}).get("schema_errors", [])
        native_locations = [
            "/" + "/".join(str(part) for part in error.get("path", []))
            for error in schema_errors
        ]
    acc.expect("原生入口失败同样定位 /price_cents", native_locations, ["/price_cents"])

    # ------------------------------------------------------------------
    # 1. 应用装配 + 同路径不同操作 + 鉴定/作用域
    # ------------------------------------------------------------------
    app = create_app()
    client = app.test_client()
    runtime = app.extensions["gateway_demo"]
    digest_v1 = runtime.registry.get("widgets", "v1").digest
    digest_v2 = runtime.registry.get("widgets", "v2").digest
    acc.check("两份批准契约指纹不同", digest_v1 != digest_v2)

    acc.section("1. 同一路径的不同操作与请求鉴定")

    resp = client.get("/api/widgets/w-42", headers={"Authorization": "Bearer demo-viewer"})
    body = resp.get_json()
    acc.expect("GET 无故障返回 200", resp.status_code, 200)
    acc.expect(
        "GET 实际发送 v1 响应体",
        body,
        {"widget_id": "w-42", "name": "演示部件 w-42", "price_cents": 1999},
    )
    acc.expect("GET 校验响应头 ok", resp.headers.get("X-Gateway-Validation"), "ok")
    record = runtime.audit[-1]
    acc.expect("第一段选定操作 getWidget", record["selection"]["operation_id"], "getWidget")
    acc.expect("选定方法 GET", record["selection"]["method"], "GET")
    acc.expect("选定路径模板", record["selection"]["path_template"], "/api/widgets/{widget_id}")
    acc.expect("选定批准版本 v1", record["selection"]["version"], "v1")
    acc.expect("快照指纹 == gateway-v1.json", record["selection"]["digest"], digest_v1)
    acc.check("第二段报告 ok", record["report"]["ok"] is True)

    resp = client.put(
        "/api/widgets/w-7",
        headers={"Authorization": "Bearer demo-editor", "Content-Type": "application/json"},
        json={"name": "更新后的名字", "price_cents": 2500},
    )
    body = resp.get_json()
    acc.expect("PUT 编辑者返回 200", resp.status_code, 200)
    acc.expect(
        "PUT 实际发送 updateWidget 自己的 v1 响应范围（含 updated）",
        body,
        {"widget_id": "w-7", "name": "更新后的名字", "price_cents": 2500, "updated": True},
    )
    record = runtime.audit[-1]
    acc.expect("同路径 PUT 选定操作 updateWidget", record["selection"]["operation_id"], "updateWidget")
    acc.expect("PUT 选定方法", record["selection"]["method"], "PUT")
    acc.check("PUT 报告 ok", record["report"]["ok"] is True)

    resp = client.get("/api/widgets/w-1", headers={"X-Demo-Upstream-Shape": "v1"})
    acc.expect("无令牌 -> 401", resp.status_code, 401)

    resp = client.put(
        "/api/widgets/w-7",
        headers={"Authorization": "Bearer demo-viewer", "Content-Type": "application/json"},
        json={"name": "不该成功"},
    )
    acc.expect("只读令牌调 PUT -> 403", resp.status_code, 403)
    denied = resp.get_json()
    acc.expect("403 回显选定操作", denied.get("selection", {}).get("operation_id"), "updateWidget")
    acc.expect("403 指明所需作用域", denied.get("required_scope"), "widgets:write")

    # 独立入口的 HTTP 包装
    resp = client.post("/__demo/validate-standalone", json={
        "contract": "v1", "method": "GET", "path": "/api/widgets/w-1",
        "status_code": 200,
        "body": {"widget_id": "w-1", "name": "x", "price_cents": -1},
    })
    acc.expect("独立校验端点失败 -> HTTP 422", resp.status_code, 422)
    acc.expect("独立端点失败位置 /price_cents", issue_locations(resp.get_json()), ["/price_cents"])
    resp = client.post("/__demo/validate-standalone", json={
        "contract": "v2", "method": "GET", "path": "/api/widgets/w-1", "status_code": 200,
        "body": {"widget_id": "w-1", "name": "x", "price": "1.00", "currency": "CNY"},
    })
    acc.expect("独立端点合法 v2 -> 200", resp.status_code, 200)
    acc.check("独立端点返回 ok", resp.get_json()["ok"] is True)

    # ------------------------------------------------------------------
    # 2. 核心扰动：请求准备后切换配置，第二段复用冻结快照
    # ------------------------------------------------------------------
    runtime.reset()
    acc.section("2. 请求准备后切换配置：第二段复用选定操作与批准版本")

    switch_headers = {
        "Authorization": "Bearer demo-viewer",
        "X-Demo-Switch-After-Prepare": "v2",   # 准备完成后把全局批准切到 v2
        "X-Demo-Upstream-Shape": "v1",          # 上游在途响应仍是 v1 形态
    }
    resp = client.get("/api/widgets/w-42", headers=switch_headers)
    sent_body = resp.get_json()
    acc.expect("切换在途请求仍被网关放行 200（按冻结 v1 核对通过）", resp.status_code, 200)
    acc.expect(
        "客户端实际收到的仍是 v1 响应体（未被 v2 契约拦截/改写）",
        sent_body,
        {"widget_id": "w-42", "name": "演示部件 w-42", "price_cents": 1999},
    )
    acc.expect("响应校验头为 ok", resp.headers.get("X-Gateway-Validation"), "ok")

    record = runtime.audit[-1]
    selection = record["selection"]
    acc.expect("选定操作仍是 getWidget", selection["operation_id"], "getWidget")
    acc.expect("快照批准版本仍是准备时的 v1", selection["version"], "v1")
    acc.expect("快照契约文件仍是 gateway-v1.json", selection["contract"], "gateway-v1.json")
    acc.expect("快照指纹仍是 v1 指纹（批准版本未被中途切换替换）", selection["digest"], digest_v1)
    acc.check("第二段报告基于 v1 快照 -> ok", record["report"]["ok"] is True)

    switch_event = record["switch_after_prepare"]
    acc.check("审计记录了“准备后切换”事件", switch_event is not None)
    if switch_event:
        acc.expect("切换方向 v1 -> v2", (switch_event["from_version"], switch_event["to_version"]), ("v1", "v2"))
        acc.expect("切换阶段标记 after_prepare", switch_event["phase"], "after_prepare")
    acc.expect(
        "审计记录切换后的全局实时配置为 v2",
        record["live_approved_after_prepare"],
        "v2",
    )
    acc.expect("运行时全局配置确实已切到 v2", runtime.config.approved_version("widgets"), "v2")

    state = client.get("/__demo/state").get_json()
    phases = [event["phase"] for event in state["config"]["switches"]]
    acc.check("状态端点的切换日志包含 after_prepare 事件", "after_prepare" in phases, str(phases))

    acc.check(
        "反证：同一 v1 体若被第二段错误地按实时 v2 核对会失败（见检查 0）",
        not report_v2_on_v1.ok and "/price" in locations_v2,
    )

    # 切换后的“下一个”请求按新配置准备：v2 形态应通过且快照版本为 v2
    resp = client.get(
        "/api/widgets/w-9",
        headers={"Authorization": "Bearer demo-viewer", "X-Demo-Upstream-Shape": "v2"},
    )
    acc.expect("新请求按 v2 准备并通过 200", resp.status_code, 200)
    body = resp.get_json()
    acc.expect("新请求实际发送 v2 响应体", body.get("price"), "19.99")
    record = runtime.audit[-1]
    acc.expect("新请求快照版本为 v2", record["selection"]["version"], "v2")
    acc.expect("新请求快照指纹为 v2", record["selection"]["digest"], digest_v2)
    acc.check("新请求报告 ok", record["report"]["ok"] is True)

    # ------------------------------------------------------------------
    # 3. 核对失败的位置 + 上游响应 vs 实际发送响应
    # ------------------------------------------------------------------
    runtime.reset()
    acc.section("3. 核对失败位置与实际发送响应（enforce / observe）")

    # 3a. enforce：数值越界 -> 拦截并改发 502 信封
    resp = client.get(
        "/api/widgets/w-bad-range",
        headers={"Authorization": "Bearer demo-viewer", "X-Demo-Upstream-Shape": "bad-range"},
    )
    envelope = resp.get_json()
    acc.expect("enforce 模式核对失败 -> 网关实际发送 502", resp.status_code, 502)
    acc.expect("502 信封错误码", envelope.get("error"), "response_contract_violation")
    acc.expect("502 信封回显选定操作", envelope.get("selection", {}).get("operation_id"), "getWidget")
    acc.expect("502 信封回显冻结版本 v1", envelope.get("selection", {}).get("version"), "v1")
    env_locations = issue_locations(envelope)
    acc.expect("失败信封给出精确位置 /price_cents", env_locations, ["/price_cents"])
    acc.check(
        "失败消息指向 minimum 约束",
        "minimum" in envelope["issues"][0]["message"],
        envelope["issues"][0]["message"],
    )
    acc.expect("失败响应头标记 failed", resp.headers.get("X-Gateway-Validation"), "failed")

    record = runtime.audit[-1]
    acc.expect("审计：上游视图实际产出 200", record["upstream"]["status"], 200)
    acc.expect("审计：上游实际响应体 price_cents=-5", record["upstream"]["body"].get("price_cents"), -5)
    acc.expect("审计：网关最终实际发送 502", record["sent"]["status"], 502)
    acc.expect("审计：最终发送的是违规信封", record["sent"]["body"].get("error"), "response_contract_violation")
    acc.expect("审计报告失败位置 /price_cents", issue_locations(record["report"]), ["/price_cents"])

    # 3b. observe：失败也原样发送上游响应，只记录位置与头
    resp = client.get(
        "/api/widgets/w-bad-range",
        headers={
            "Authorization": "Bearer demo-viewer",
            "X-Demo-Upstream-Shape": "bad-range",
            "X-Demo-Validation-Mode": "observe",
        },
    )
    body = resp.get_json()
    acc.expect("observe 模式保留上游 200", resp.status_code, 200)
    acc.expect("observe 模式客户端实际收到违规上游体（price_cents=-5）", body.get("price_cents"), -5)
    acc.expect("observe 模式响应头仍标记 failed", resp.headers.get("X-Gateway-Validation"), "failed")
    record = runtime.audit[-1]
    acc.expect("observe 审计：实际发送状态为上游 200", record["sent"]["status"], 200)
    acc.expect("observe 审计：核对位置仍是 /price_cents", issue_locations(record["report"]), ["/price_cents"])

    # 3c. 状态码不在操作登记的响应范围内 -> 位置 /status
    resp = client.get(
        "/api/widgets/w-unknown",
        headers={"Authorization": "Bearer demo-viewer", "X-Demo-Upstream-Shape": "unknown-status"},
    )
    envelope = resp.get_json()
    acc.expect("未登记状态 202 -> enforce 502", resp.status_code, 502)
    acc.expect("状态越界失败位置 /status", issue_locations(envelope), ["/status"])
    acc.check(
        "/status 问题消息包含未知状态 202",
        "202" in envelope["issues"][0]["message"],
        envelope["issues"][0]["message"],
    )

    # 3d. 类型错误同样定位到字段
    resp = client.get(
        "/api/widgets/w-bad-type",
        headers={"Authorization": "Bearer demo-viewer", "X-Demo-Upstream-Shape": "bad-type"},
    )
    envelope = resp.get_json()
    acc.expect("类型错误 -> 502", resp.status_code, 502)
    acc.expect("类型错误位置 /price_cents", issue_locations(envelope), ["/price_cents"])
    acc.check("类型错误消息提到 integer", "integer" in envelope["issues"][0]["message"])

    # ------------------------------------------------------------------
    # 收尾：控制端点重置后回到 v1
    # ------------------------------------------------------------------
    acc.section("4. 控制端点")
    resp = client.post("/__demo/reset")
    acc.expect("reset 后配置回到 v1", resp.get_json()["config"]["approved"]["widgets"], "v1")
    resp = client.get("/__demo/health")
    acc.expect("health 200", resp.status_code, 200)
    acc.check("health 报告 openapi_core 版本", bool(resp.get_json().get("openapi_core")))

    return acc.summary()


if __name__ == "__main__":
    raise SystemExit(main())
