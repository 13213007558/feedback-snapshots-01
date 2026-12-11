"""Falcon ASGI application wiring for the rule-generation switch scenario.

Routes:

* ``GET  /status``           - JSON status page: current rule generation plus
                               every session's pinned generation/attribution.
* ``GET  /status/page``      - Small human-readable HTML status page.
* ``POST /admin/rules``      - In-place rule control (``withdraw_trial``).
* ``GET  /ws/producer``      - Production WebSocket entry (stable standard).
* ``GET  /ws/console``       - Operator console WebSocket entry (generation
                               pinned at handshake).

The same process serves the switch: the control call atomically swaps the
registry and asks the hub to retire the old-generation console sessions
using their original rule. No process restart or listener rebind happens.
"""

from __future__ import annotations

import html
from typing import Any

import falcon
from falcon.asgi import App as AsgiApp

from .backlog import DEFAULT_BACKLOG_LIMIT
from .backlog import DEFAULT_SESSION_QUOTA
from .generations import RuleRegistry
from .hub import Hub
from .hub import new_session_id
from .hub import Session
from .protocol import ENDPOINT_CONSOLE
from .protocol import ENDPOINT_PRODUCER
from .protocol import ROLE_CONSOLE
from .protocol import ROLE_PRODUCER
from .trace import TraceRecorder


class RuleSwitchService:
    """Owns the registry, trace and hub shared by all routes."""

    def __init__(
        self,
        *,
        registry: RuleRegistry | None = None,
        trace: TraceRecorder | None = None,
        tick_interval: float = 0.02,
        budget_limit_bytes: int = DEFAULT_BACKLOG_LIMIT,
        session_quota_bytes: int = DEFAULT_SESSION_QUOTA,
        echo_trace: bool = False,
        trace_path: str | None = None,
    ) -> None:
        self.registry = registry or RuleRegistry()
        self.trace = trace or TraceRecorder(echo=echo_trace, trace_path=trace_path)
        self.hub = Hub(
            self.registry,
            self.trace,
            tick_interval=tick_interval,
            budget_limit_bytes=budget_limit_bytes,
            session_quota_bytes=session_quota_bytes,
        )

    def withdraw_trial(self) -> dict[str, Any]:
        """Apply the trial-rule withdrawal in place and retire old consoles."""
        switch = self.registry.withdraw_trial()
        self.trace.rule_switch(
            old=switch.old,
            new=switch.new,
            old_rule=switch.old_rule,
            new_rule=switch.new_rule,
            changed=switch.changed,
        )
        retired: list[str] = []
        if switch.changed:
            retired = self.hub.retire_console_generation(switch.old)
        return {
            'switch': switch.public(),
            'retired_console_sessions': retired,
            'status': self.hub.snapshot(),
        }

    def create_app(self) -> AsgiApp[falcon.asgi.Request, falcon.asgi.Response]:
        """Build and route the Falcon ASGI application."""
        app: AsgiApp[falcon.asgi.Request, falcon.asgi.Response] = AsgiApp()
        app.add_route('/status', StatusResource(self))
        app.add_route('/status/page', StatusPageResource(self))
        app.add_route('/admin/rules', RuleControlResource(self))
        app.add_route(
            ENDPOINT_PRODUCER,
            WebSocketEntryResource(self, ROLE_PRODUCER, ENDPOINT_PRODUCER),
        )
        app.add_route(
            ENDPOINT_CONSOLE,
            WebSocketEntryResource(self, ROLE_CONSOLE, ENDPOINT_CONSOLE),
        )
        return app


class StatusResource:
    """JSON status page reporting the current rule and pinned sessions."""

    def __init__(self, service: RuleSwitchService) -> None:
        self.service = service

    async def on_get(
        self, req: falcon.asgi.Request, resp: falcon.asgi.Response
    ) -> None:
        """Return the coherent current-generation and session snapshot."""
        registry = self.service.registry
        snapshot = self.service.hub.snapshot()
        resp.media = {
            'service': 'rule-generation-switch',
            'current_generation': registry.current.generation,
            'current_rule': registry.current.rule_id,
            'current_console_protocol': registry.current.console_protocol,
            'rules': [rule.public() for rule in registry.history],
            **snapshot,
        }


class StatusPageResource:
    """Minimal HTML status page so operators can see rule attribution."""

    def __init__(self, service: RuleSwitchService) -> None:
        self.service = service

    async def on_get(
        self, req: falcon.asgi.Request, resp: falcon.asgi.Response
    ) -> None:
        """Render current rule plus a per-session attribution table."""
        registry = self.service.registry
        snapshot = self.service.hub.snapshot()
        rows = []
        for session in snapshot['sessions']:
            rows.append(
                '<tr>'
                f'<td>{html.escape(session["session_id"])}</td>'
                f'<td>{html.escape(session["role"])}</td>'
                f'<td>{session["pinned_generation"]}</td>'
                f'<td>{html.escape(session["rule_id"])}</td>'
                f'<td>{html.escape(session["protocol"])}</td>'
                f'<td>{html.escape(session["state"])}</td>'
                f'<td>{session["sent"]}</td>'
                f'<td>{session["queued_bytes"]}</td>'
                '</tr>'
            )
        page = f"""<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>规则代状态页</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}}
table{{border-collapse:collapse;margin-top:1rem}}
th,td{{border:1px solid #bbb;padding:.35rem .6rem;font-size:.9rem}}
th{{background:#f0f0f0;text-align:left}}
.badge{{display:inline-block;padding:.15rem .6rem;border-radius:999px;
background:#e6f4ea;color:#1e6b3a;font-weight:600}}
</style></head>
<body>
<h1>WebSocket 规则代状态</h1>
<p>当前规则代：<span class="badge">gen {registry.current.generation} ·
{html.escape(registry.current.rule_id)}</span>
（控制台协议 {html.escape(registry.current.console_protocol)}）</p>
<p>进程 PID {snapshot['pid']} · tick {snapshot['tick']} ·
会话 {snapshot['session_count']} · 积压 {snapshot['backlog_bytes']} B /
上限 {snapshot['budget_limit_bytes']} B · 峰值 {snapshot['peak_backlog_bytes']} B</p>
<table>
<thead><tr><th>会话</th><th>入口</th><th>握手代</th><th>规则</th>
<th>协议</th><th>状态</th><th>已发帧</th><th>排队字节</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="8">无活动会话</td></tr>'}</tbody>
</table>
</body></html>
"""
        resp.content_type = 'text/html; charset=utf-8'
        resp.text = page


class RuleControlResource:
    """In-place rule configuration control endpoint."""

    def __init__(self, service: RuleSwitchService) -> None:
        self.service = service

    async def on_post(
        self, req: falcon.asgi.Request, resp: falcon.asgi.Response
    ) -> None:
        """Apply a rule action; currently supports ``withdraw_trial``."""
        try:
            media = await req.get_media()
        except Exception:  # noqa: BLE001 - empty or non-JSON body is treated as default
            media = {}
        if media is None:
            media = {}
        if not isinstance(media, dict):
            raise falcon.HTTPBadRequest(
                title='Invalid control payload',
                description='request body must be a JSON object',
            )

        action = str(media.get('action', 'withdraw_trial'))
        if action == 'withdraw_trial':
            resp.media = {'ok': True, **self.service.withdraw_trial()}
            return
        raise falcon.HTTPBadRequest(
            title='Unknown rule action',
            description=f'unsupported action: {action!r}',
        )


class WebSocketEntryResource:
    """WebSocket resource for one of the two named entries."""

    def __init__(self, service: RuleSwitchService, role: str, endpoint: str) -> None:
        self.service = service
        self.role = role
        self.endpoint = endpoint

    async def on_websocket(
        self, req: falcon.asgi.Request, ws: falcon.asgi.WebSocket
    ) -> None:
        """Pin the current generation at handshake and run the session."""
        # Single synchronous attribute read: the generation is pinned for the
        # whole life of this connection, regardless of later registry swaps.
        self.service.hub.start_feed()
        rule = self.service.registry.current
        session = Session(
            session_id=new_session_id(),
            role=self.role,
            endpoint=self.endpoint,
            rule=rule,
            transport=ws,
            trace=self.service.trace,
            budget=self.service.hub.budget,
            accept_headers_supported=ws.supports_accept_headers,
            on_finished=self.service.hub.discard,
        )
        self.service.hub.add(session)
        try:
            await session.run()
        finally:
            self.service.hub.discard(session.session_id)
