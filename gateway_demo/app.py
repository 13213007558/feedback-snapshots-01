"""最小本地 OpenAPI + Flask 网关演示应用。

阶段划分（对应题目里“请求鉴定”和“输出校验”可能由不同中间件完成）：

- ``prepare_gateway_request``（第一段，before_request）：
  Bearer 令牌鉴定 -> 按当前批准版本的 OpenAPI 契约解析实际操作 ->
  冻结 :class:`OperationSelection` 到 ``flask.g`` -> 按选定操作核对作用域 ->
  执行“请求准备后切换配置”的演示扰动（``X-Demo-Switch-After-Prepare``）。
- 视图：模拟上游部件服务，按 ``X-Demo-Upstream-Shape`` 返回
  v1/v2/各类违规响应。
- ``validate_sent_response``（第二段，after_request）：
  只复用 ``g.selection`` 快照核对“实际发出的响应”，产出带位置的报告；
  enforce 模式下核对失败把响应替换为 502 违规信封，observe 模式原样放行。

控制端点（``/__demo/*``）供验收脚本和手工 curl 使用。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

# 允许直接 `python gateway_demo/app.py` 运行（把仓库根放到 sys.path）
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import openapi_core  # noqa: E402
from flask import Flask, g, jsonify, request  # noqa: E402

from gateway_demo.state import (  # noqa: E402
    API_PREFIX,
    CONTROL_PREFIX,
    OPERATION_SCOPES,
    TOKENS,
    GatewayRuntime,
    _now_iso,
)
from gateway_demo.validator import validate_response, validate_with_selection  # noqa: E402


def _safe_json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return raw.decode("utf-8", errors="replace")[:500]


def _get_payload(shape: str, widget_id: str) -> tuple[dict[str, Any], int]:
    """GET 视图的上游响应构造；shape 全部是演示用确定性脚本。"""

    name = f"演示部件 {widget_id}"
    if shape in ("v1", "v1-good"):
        return {"widget_id": widget_id, "name": name, "price_cents": 1999}, 200
    if shape == "v2":
        return {
            "widget_id": widget_id,
            "name": name,
            "price": "19.99",
            "currency": "CNY",
            "tags": ["demo"],
        }, 200
    if shape == "bad-range":
        # v1 WidgetV1.price_cents minimum=0；-5 会在 /price_cents 定位失败
        return {"widget_id": widget_id, "name": "坏部件", "price_cents": -5}, 200
    if shape == "bad-type":
        return {"widget_id": widget_id, "name": "坏部件", "price_cents": "soon"}, 200
    if shape == "missing-field":
        return {"widget_id": widget_id, "name": "缺字段部件"}, 200
    if shape == "v2-bad-pattern":
        # v2 WidgetV2.price 要求 ^\d+\.\d{2}$；"19.9" 失败在 /price
        return {"widget_id": widget_id, "name": name, "price": "19.9", "currency": "CNY"}, 200
    if shape == "unknown-status":
        # 该操作只登记了 200/404 -> 状态越界，失败位置 /status
        return {"accepted": True, "widget_id": widget_id}, 202
    # 未知 shape 按当前线上主流 v1 形态处理
    return {"widget_id": widget_id, "name": name, "price_cents": 1999}, 200


def _put_payload(shape: str, widget_id: str, body_in: dict[str, Any]) -> tuple[dict[str, Any], int]:
    name = str(body_in.get("name") or f"演示部件 {widget_id}")
    if shape == "unknown-status":
        return {"accepted": True, "widget_id": widget_id}, 202
    if shape == "v2":
        return {
            "widget_id": widget_id,
            "name": name,
            "price": str(body_in.get("price") or "25.00"),
            "currency": str(body_in.get("currency") or "CNY"),
            "revision": 3,
        }, 200
    if shape == "bad-range":
        return {"widget_id": widget_id, "name": "坏部件", "price_cents": -1, "updated": True}, 200
    # 默认 v1 updateWidget 响应范围（WidgetUpdatedV1，含 updated）
    price_cents = body_in.get("price_cents", 2500)
    return {
        "widget_id": widget_id,
        "name": name,
        "price_cents": price_cents,
        "updated": True,
    }, 200


def create_app(runtime: Optional[GatewayRuntime] = None) -> Flask:
    app = Flask(__name__)
    rt = runtime or GatewayRuntime()
    app.extensions["gateway_demo"] = rt

    # ------------------------------------------------------------------
    # 第一段中间件：请求鉴定 + 操作/批准版本选定（请求准备）
    # ------------------------------------------------------------------
    @app.before_request
    def prepare_gateway_request():
        if request.path.startswith(CONTROL_PREFIX) or request.path == "/":
            return None
        if not request.path.startswith(API_PREFIX):
            return None

        # 1) 鉴定：Bearer 令牌 -> 调用方与作用域
        authorization = request.headers.get("Authorization", "")
        token = ""
        if authorization.startswith("Bearer "):
            token = authorization[len("Bearer "):].strip()
        caller = TOKENS.get(token)
        if caller is None:
            g.skip_response_validation = True
            rt.add_audit({
                "kind": "auth_failure",
                "request": {"method": request.method, "path": request.path},
                "reason": "missing_or_unknown_token",
            })
            return jsonify({
                "error": "unauthorized",
                "message": "需要有效的演示令牌：Bearer demo-viewer 或 demo-editor",
            }), 401
        g.token = token
        g.caller = caller

        # 2) 选定：读取此刻全局批准版本，解析同路径上实际命中的操作并冻结快照
        approved_version = rt.config.approved_version("widgets")
        try:
            selection = rt.registry.select_operation(
                request.method, request.path, line="widgets", version=approved_version
            )
        except Exception as exc:  # 路径/方法不在任何登记契约内
            g.skip_response_validation = True
            rt.add_audit({
                "kind": "operation_not_registered",
                "request": {"method": request.method, "path": request.path},
                "approved_version": approved_version,
                "error": f"{type(exc).__name__}: {exc}",
            })
            return jsonify({
                "error": "operation_not_registered",
                "message": f"{request.method} {request.path} 未在任何已批准契约中登记",
                "approved_version": approved_version,
            }), 404
        g.selection = selection

        # 3) 按“实际选定的操作”核对作用域（鉴定与选路在此汇合）
        required_scope = OPERATION_SCOPES.get(selection.operation_id)
        g.required_scope = required_scope
        if required_scope and required_scope not in caller["scopes"]:
            g.skip_response_validation = True
            rt.add_audit({
                "kind": "scope_denied",
                "request": {"method": request.method, "path": request.path},
                "caller": {"principal": caller["principal"], "scopes": caller["scopes"]},
                "selection": selection.summary(),
                "required_scope": required_scope,
            })
            return jsonify({
                "error": "forbidden",
                "message": f"调用方缺少操作 {selection.operation_id} 所需作用域 {required_scope}",
                "selection": selection.summary(),
                "required_scope": required_scope,
            }), 403

        g.prepared_at = _now_iso()

        # 4) 题目要求的扰动：请求准备完成后切换配置（模拟批准版本推送/重载）。
        #    切换只改全局配置；g.selection 快照不受影响。
        switch_target = request.headers.get("X-Demo-Switch-After-Prepare", "").strip()
        if switch_target:
            known = rt.registry.versions("widgets")
            if switch_target not in known:
                g.skip_response_validation = True
                return jsonify({
                    "error": "bad_switch_target",
                    "message": f"X-Demo-Switch-After-Prepare 只能取 {known}",
                }), 400
            event = rt.config.switch(
                "widgets",
                switch_target,
                reason="header-triggered switch after request preparation",
                phase="after_prepare",
            )
            g.switch_event = event.to_dict()
        return None

    # ------------------------------------------------------------------
    # 上游视图（演示里由同一个 Flask 应用扮演；可被脚本头安排成各种响应）
    # ------------------------------------------------------------------
    @app.get("/")
    def index():
        return jsonify({
            "service": "gateway-demo",
            "openapi_core": getattr(openapi_core, "__version__", "unknown"),
            "api": [
                "GET  /api/widgets/<widget_id>  (getWidget)",
                "PUT  /api/widgets/<widget_id>  (updateWidget)",
            ],
            "controls": [
                "GET  /__demo/state",
                "GET  /__demo/audit",
                "POST /__demo/config/switch",
                "POST /__demo/reset",
                "POST /__demo/validate-standalone",
            ],
            "tokens": ["demo-viewer (widgets:read)", "demo-editor (widgets:read+write)"],
            "demo_headers": [
                "X-Demo-Switch-After-Prepare: v2",
                "X-Demo-Upstream-Shape: v1|v2|bad-range|bad-type|missing-field|v2-bad-pattern|unknown-status",
                "X-Demo-Validation-Mode: enforce|observe",
            ],
        })

    @app.get("/api/widgets/<widget_id>")
    def get_widget(widget_id: str):
        shape = request.headers.get("X-Demo-Upstream-Shape", "v1")
        payload, status = _get_payload(shape, widget_id)
        return jsonify(payload), status

    @app.put("/api/widgets/<widget_id>")
    def update_widget(widget_id: str):
        shape = request.headers.get("X-Demo-Upstream-Shape", "v1-put")
        body_in = request.get_json(silent=True) or {}
        payload, status = _put_payload(shape, widget_id, body_in)
        return jsonify(payload), status

    # ------------------------------------------------------------------
    # 第二段中间件：输出校验，复用 g.selection（实际操作 + 批准版本快照）
    # ------------------------------------------------------------------
    @app.after_request
    def validate_sent_response(response):
        selection = getattr(g, "selection", None)
        # 第一段中间件自己产生的短路响应（401/403/404/400）不属于上游操作响应，
        # 不进入“选定操作响应范围”核对。
        if getattr(g, "skip_response_validation", False):
            return response
        if not request.path.startswith(API_PREFIX) or selection is None:
            return response

        raw = response.get_data()
        report = validate_with_selection(
            selection,
            status_code=response.status_code,
            payload=raw,
            headers=dict(response.headers),
            content_type=response.mimetype or "application/json",
        )
        mode = request.headers.get(
            "X-Demo-Validation-Mode", app.config.get("GATEWAY_VALIDATION_MODE", "enforce")
        ).lower()
        upstream_body = _safe_json(raw)

        record: dict[str, Any] = {
            "kind": "response_check",
            "request": {
                "method": request.method,
                "path": request.path,
                "widget_id": request.view_args.get("widget_id") if request.view_args else None,
            },
            "caller": {
                "principal": g.caller["principal"],
                "scopes": g.caller["scopes"],
                "token": getattr(g, "token", None),
            },
            "selection": report.selection,
            "switch_after_prepare": getattr(g, "switch_event", None),
            "live_approved_after_prepare": rt.config.approved_version("widgets"),
            "validation_mode": mode,
            "upstream": {
                "status": response.status_code,
                "body": upstream_body,
                "content_type": response.mimetype,
            },
            "report": report.to_dict(),
        }

        response.headers["X-Gateway-Validation"] = "ok" if report.ok else "failed"
        response.headers["X-Gateway-Validation-Issues"] = str(len(report.issues))

        if report.ok or mode == "observe":
            # 成功：原响应原样发出；observe 模式：即使失败也原样发出，只记录/带头
            record["sent"] = {"status": response.status_code, "body": upstream_body}
            rt.add_audit(record)
            return response

        # enforce + 核对失败：网关拦截上游响应，改发 502 违规信封，
        # 信封里带选定操作/版本与精确失败位置。
        envelope = {
            "error": "response_contract_violation",
            "message": "实际响应未通过“请求准备阶段选定操作 + 批准版本”的响应范围核对",
            "selection": report.selection,
            "issues": report.to_dict()["issues"],
        }
        blocked = jsonify(envelope)
        blocked.status_code = 502
        blocked.headers["X-Gateway-Validation"] = "failed"
        blocked.headers["X-Gateway-Validation-Issues"] = str(len(report.issues))
        record["sent"] = {"status": 502, "body": _safe_json(blocked.get_data())}
        rt.add_audit(record)
        return blocked

    # ------------------------------------------------------------------
    # 演示控制端点
    # ------------------------------------------------------------------
    @app.get("/__demo/health")
    def demo_health():
        return jsonify({"ok": True, "openapi_core": getattr(openapi_core, "__version__", "?")})

    @app.get("/__demo/state")
    def demo_state():
        return jsonify({"config": rt.config.snapshot(), "audit_count": len(rt.audit)})

    @app.post("/__demo/config/switch")
    def demo_config_switch():
        data = request.get_json(silent=True) or {}
        line = str(data.get("line", "widgets"))
        version = str(data.get("version", ""))
        if version not in rt.registry.versions(line):
            return jsonify({"error": "unknown_version", "known": rt.registry.versions(line)}), 400
        event = rt.config.switch(
            line,
            version,
            reason=str(data.get("reason", "control endpoint switch")),
            phase="manual",
        )
        return jsonify({"switched": event.to_dict(), "config": rt.config.snapshot()})

    @app.get("/__demo/audit")
    def demo_audit():
        return jsonify({"audit": rt.audit})

    @app.post("/__demo/reset")
    def demo_reset():
        rt.reset()
        return jsonify({"reset": True, "config": rt.config.snapshot()})

    @app.post("/__demo/validate-standalone")
    def demo_validate_standalone():
        """普通独立校验入口的 HTTP 包装：现有调用方可以不走中间件直接核对。"""

        data = request.get_json(silent=True) or {}
        report = validate_response(
            rt.registry,
            str(data.get("method", "GET")).upper(),
            str(data.get("path", "/api/widgets/w-1")),
            int(data.get("status_code", 200)),
            data.get("body"),
            line=str(data.get("line", "widgets")),
            version=str(data.get("contract", "v1")),
        )
        return jsonify(report.to_dict()), 200 if report.ok else 422

    return app


app = create_app()


def main() -> None:
    import os

    port = int(os.environ.get("PORT", "8765"))
    app.run(host="127.0.0.1", port=port, debug=False)


if __name__ == "__main__":
    main()
