"""Render the merged transcript into a Chinese Markdown record."""

from __future__ import annotations

import json
from typing import Any

from .backend import display_path

SCENARIO_TITLES = {
    "overlap-failer-exits-first": "场景一 · 重叠读取：失败方 A 先离开，存活方 B 继续读",
    "overlap-survivor-exits-first": "场景二 · 顺序相反：健康方 B 先离开，A 持文件续读之后失败",
    "reentrancy-nested": "场景三 · 重入：外层作用域内嵌套打开同名资源，内层失败不外溢",
}
SCENARIO_ORDER = [
    "overlap-failer-exits-first",
    "overlap-survivor-exits-first",
    "reentrancy-nested",
]


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " `↵` ")


def _short_sha(value: Any, length: int = 12) -> str:
    if not value:
        return "-"
    return str(value)[:length]


def _event_bullet(event: dict[str, Any]) -> str:
    kind = event.get("kind", "")
    seq = event.get("seq")
    call = event.get("call_id") or event.get("outer_call") or ""
    head = f"`#{seq}` **{kind}**" + (f" `{call}`" if call else "")

    if kind == "package_imported":
        return f"- {head}：`tiny_pkg` 从 `{_rel(event.get('module_file'))}` 导入，loader=`{event.get('loader')}`"
    if kind == "grant_issued":
        return f"- {head}：签发使用权 `{event.get('grant_id')}`（resource=`{event.get('resource')}`）"
    if kind == "traversable_resolved":
        return f"- {head}：`importlib_resources.files(...).joinpath(...)` 解析为 `{event.get('traversable_type')}` → `{_rel(event.get('traversable'))}`"
    if kind == "grant_and_path_handed":
        return f"- {head}：**使用权与实际路径一并交给处理器** `{event.get('grant_id')}` → `{event.get('path_rel')}`"
    if kind == "hold_acquired":
        state = event.get("file_state") or {}
        return (
            f"- {head}：进入作用域并取得文件 `{event.get('path_rel')}`"
            f"（exists={state.get('exists')}, size={state.get('size')}, sha256=`{_short_sha(state.get('sha256'))}`）"
        )
    if kind == "resource_read":
        return (
            f"- {head}：读取 [{event.get('label')}] → `{event.get('path_rel')}`，"
            f"{event.get('bytes')} B，sha256=`{_short_sha(event.get('sha256'), 16)}`；"
            f"实际内容（JSON 转义，全文见 transcript）：`{event.get('content_json')}`"
        )
    if kind == "overlap_checkpoint":
        holders = "; ".join(
            f"{h['call_id']}→`{h['path_rel']}`(exists={h['file_state'].get('exists')},"
            f"sha=`{_short_sha(h['file_state'].get('sha256'))}`)"
            for h in event.get("holders", [])
        )
        return f"- {head}：重叠检查点 [{event.get('label')}]：{holders}"
    if kind == "denied_attempt_start":
        return f"- {head}：第三项 `{event.get('call_id')}` 发起打开尝试；尝试前临时目录条目 {len(event.get('temp_entries_before', []))} 个"
    if kind == "access_denied":
        return (
            f"- {head}：**未获准，拒绝打开**（{event.get('error_type')}: {event.get('error')}）；"
            f"进入作用域={event.get('entered_scope')}；临时条目 before={event.get('temp_entries_before')} "
            f"after={event.get('temp_entries_after')}；新增临时副本={event.get('new_temp_entries')}"
        )
    if kind == "reentry_call":
        return f"- {head}：重入调用链 `{event.get('outer_call')}` → `{event.get('inner_call')}`：{event.get('message')}"
    if kind == "processor_failure_point":
        extra = event.get("peer_still_holding") or event.get("peer_already_exited") or event.get("outer_still_holding") or ""
        return f"- {head}：处理器在中途抛出失败：{event.get('message')}" + (f"；对端状态：`{extra}`" if extra else "")
    if kind == "processor_raised":
        return f"- {head}：异常穿过 `as_file` 作用域：`{event.get('error_type')}: {event.get('error')}`"
    if kind == "failure_propagated":
        return f"- {head}：失败已传播到场景编排层（`{event.get('error')}`），该持有者作用域完成退出清理"
    if kind == "processor_completed":
        return f"- {head}：{event.get('message')}"
    if kind == "scope_closed":
        return f"- {head}：处理器侧句柄关闭（本持有者累计读取 {event.get('read_count')} 次）"
    if kind == "holder_exited":
        state = event.get("file_state_after_exit") or {}
        entries = event.get("temp_entries") or []
        return (
            f"- {head}：**持有者退出后的文件状态** `{event.get('call_id')}` → `{event.get('path_rel')}`："
            f"exists={state.get('exists')}, is_file={state.get('is_file')}, "
            f"size={state.get('size')}, sha256=`{_short_sha(state.get('sha256'))}`；"
            f"私有临时目录现存条目={entries}"
        )
    if kind == "post_exit_use_attempt":
        return f"- {head}：退出后再次使用 `{event.get('call_id')}` → 被作用域拦截={event.get('rejected_by_scope')}（{event.get('error')}）"
    if kind == "scenario_end":
        return f"- {head}：场景结束，实际离开顺序 `{event.get('exit_order')}`"
    if kind in (
        "original_package_state_before",
        "original_package_state_after",
        "zip_artifact",
        "run_start",
        "scenario_start",
    ):
        return ""
    return f"- {head}：{json.dumps({k: v for k, v in event.items() if k not in ('seq', 'kind', 'scenario')}, ensure_ascii=False)[:500]}"


def _rel(path: Any) -> str:
    if not path:
        return "-"
    return display_path(path)


def _checks_table(checks: list[dict[str, Any]], scenario: str | None = None) -> list[str]:
    rows = [c for c in checks if scenario is None or c.get("scenario") == scenario]
    lines = [
        "",
        "| 断言 | 结果 | 证据 |",
        "| --- | --- | --- |",
    ]
    for check in rows:
        mark = "✅ PASS" if check["ok"] else "❌ FAIL"
        lines.append(f"| `{_cell(check['name'])}` | {mark} | {_cell(check.get('detail', ''))} |")
    return lines


def _exit_state_table(events: list[dict[str, Any]]) -> list[str]:
    exits = [e for e in events if e.get("kind") == "holder_exited"]
    lines = [
        "",
        "| 离开序 | 持有者 | 记录路径（相对 lab） | 退出后 exists | size | sha256(12) |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for index, event in enumerate(exits, start=1):
        state = event.get("file_state_after_exit") or {}
        lines.append(
            f"| {index} | `{_cell(event.get('call_id'))}` | `{_cell(event.get('path_rel'))}` "
            f"| {state.get('exists')} | {state.get('size') or '-'} | `{_short_sha(state.get('sha256'))}` |"
        )
    return lines


def _render_backend(backend: str, report: dict[str, Any]) -> list[str]:
    lines = [f"### 后端 `{backend}`", ""]
    lines.append(
        f"- 包来源 `tiny_pkg.__file__`：`{_rel(report.get('tiny_pkg_file'))}`"
    )
    lines.append(
        f"- 运行环境：Python `{str(report.get('python', '').splitlines()[0])}`；"
        f"`importlib_resources` 来自 `{_rel(report.get('importlib_resources_file'))}`"
    )
    lines.append(
        f"- 断言统计：{report.get('checks_passed')}/{report.get('checks_total')} 通过"
        + ("" if report.get("ok") else f"，失败 {report.get('checks_failed')}")
    )
    lines.append("")

    events = report.get("events", [])
    for scenario in SCENARIO_ORDER:
        scenario_events = [e for e in events if e.get("scenario") == scenario]
        if not scenario_events:
            continue
        start = next((e for e in scenario_events if e.get("kind") == "scenario_start"), None)
        title = SCENARIO_TITLES[scenario]
        lines.append(f"#### {title}")
        if start and start.get("title"):
            lines.append("")
            lines.append(f"> {start['title']}")
        lines.append("")
        for event in scenario_events:
            bullet = _event_bullet(event)
            if bullet:
                lines.append(bullet)
        lines.extend(_exit_state_table(scenario_events))
        lines.extend(_checks_table(report.get("checks", []), scenario))
        lines.append("")
    return lines


def render_markdown(merged: dict[str, Any]) -> str:
    canonical = merged.get("canonical", {})
    zip_info = merged.get("zip", {})
    summary = merged.get("summary", {})
    lines: list[str] = [
        "# 资源作用域授权实验记录（FB-20261205-WORK-57244）",
        "",
        "本记录由 `resource_scope_lab/run_record.py` 自动生成，覆盖**目录包**与 **zip 副本**两个后端、",
        "**重叠失败先离开 / 健康方先离开（顺序相反）** 两种离开次序，以及**嵌套重入**场景。",
        "逐事件的完整机器记录（含每次读取的完整内容、绝对路径、文件快照）见 `records/transcript.json`；",
        "每个后端子进程的原始记录见 `records/runs/directory.json` 与 `records/runs/zip.json`。",
        "",
        "## 一、总体结论",
        "",
        f"- 断言合计 **{summary.get('passed')}/{summary.get('total')} 通过**；总体状态："
        + ("✅ **全部符合预期**" if merged.get("ok") else "❌ 存在失败断言（见文末清单）"),
    ]
    for item in merged.get("conclusions", []):
        lines.append(f"- {item}")
    lines += [
        "",
        "## 二、实验对象与实际内容",
        "",
        f"- 目录包：`resource_scope_lab/package_src/tiny_pkg/`（`__init__.py` + `asset.txt`），"
        f"资源 `{canonical.get('path_rel')}` 为 {canonical.get('bytes')} 字节，"
        f"sha256=`{canonical.get('sha256')}`。",
        f"- zip 副本：`resource_scope_lab/artifacts/tiny_pkg.zip`"
        f"（sha256=`{_short_sha(zip_info.get('sha256'), 16)}`，由 `scope_lab/backend.py:build_zip` 确定性构建）。",
        "- 两个后端读取的是**同一份资源内容**，每次 `resource_read` 事件都在 transcript 中记录了完整文本与哈希。",
        "",
        "```text",
        canonical.get("text", "").rstrip("\n"),
        "```",
        "",
        "zip 成员：",
        "",
        "| 成员 | 大小 | sha256(16) |",
        "| --- | --- | --- |",
    ]
    for member in zip_info.get("members", []):
        lines.append(f"| `{_cell(member.get('name'))}` | {member.get('size')} | `{_short_sha(member.get('sha256'), 16)}` |")

    lines += ["", "## 三、逐场景时间线与退出后文件状态", ""]
    for backend, report in merged.get("backends", {}).items():
        lines.extend(_render_backend(backend, report))

    lines += [
        "## 四、跨后端与收尾断言",
        "",
        *_checks_table(merged.get("cross_checks", [])),
        "",
        "## 五、复现方式",
        "",
        "```sh",
        "# 在仓库根目录（使用仓库 .venv 的解释器）",
        ".venv/bin/python resource_scope_lab/run_record.py",
        "",
        "# 只跑一个后端（输出 JSON 到指定文件）",
        ".venv/bin/python resource_scope_lab/run_record.py --backend zip --out records/runs/zip.json",
        "",
        "# 可选：端到端 pytest 校验",
        ".venv/bin/pytest resource_scope_lab/tests -q",
        "```",
        "",
        "运行结束后：`resource_scope_lab/records/REPORT.md`（本文件）、",
        "`resource_scope_lab/records/transcript.json`（完整记录）。",
        "目录包内原有文件与 `artifacts/tiny_pkg.zip` 均保持存在且哈希不变。",
        "",
    ]
    return "\n".join(lines)
