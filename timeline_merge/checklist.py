"""小型审阅清单的生成、渲染与“重开重算”校验。

- :func:`build_checklist` 从冻结证据 + plist 重新计算全部结论，写出
  ``review/checklist.json``（机器可读证明）与 ``review/checklist.md``（人读清单）。
- :func:`verify_checklist` 重新跑一遍引擎并与已存 JSON 逐字段比对，
  实现“重开清单，结论与原单位均可重算”。
"""

from __future__ import annotations

import json
from fractions import Fraction
from pathlib import Path
from typing import Any

from .engine import report_to_jsonable, run_review
from .evidence import DEFAULT_CHECKLIST_DIR, DEFAULT_EVIDENCE

CHECKLIST_JSON_NAME = "checklist.json"
CHECKLIST_MD_NAME = "checklist.md"


def build_checklist(
    evidence_path: str | Path = DEFAULT_EVIDENCE,
    out_dir: str | Path = DEFAULT_CHECKLIST_DIR,
) -> tuple[Path, Path, dict[str, Any]]:
    """Compute the review report and write both checklist artifacts."""
    report = report_to_jsonable(run_review(evidence_path))
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    json_path = out_path / CHECKLIST_JSON_NAME
    md_path = out_path / CHECKLIST_MD_NAME
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return json_path, md_path, report


def _diff_json(stored: Any, fresh: Any, path: str = "$") -> list[str]:
    """Return a short list of differing JSON paths between stored and recomputed proof."""
    diffs: list[str] = []
    if type(stored) is not type(fresh):
        return [f"{path}: type {type(stored).__name__} != {type(fresh).__name__}"]
    if isinstance(stored, dict):
        for key in sorted(set(stored) | set(fresh)):
            if key not in stored:
                diffs.append(f"{path}.{key}: missing in stored checklist")
            elif key not in fresh:
                diffs.append(f"{path}.{key}: missing in recomputation")
            else:
                diffs.extend(_diff_json(stored[key], fresh[key], f"{path}.{key}"))
    elif isinstance(stored, list):
        if len(stored) != len(fresh):
            diffs.append(f"{path}: length {len(stored)} != {len(fresh)}")
        for index, (left, right) in enumerate(zip(stored, fresh)):
            diffs.extend(_diff_json(left, right, f"{path}[{index}]"))
    elif stored != fresh:
        diffs.append(f"{path}: stored={stored!r} recomputed={fresh!r}")
    return diffs


def verify_checklist(
    checklist_path: str | Path = DEFAULT_CHECKLIST_DIR / CHECKLIST_JSON_NAME,
    evidence_path: str | Path = DEFAULT_EVIDENCE,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Recompute the report and compare it against a stored checklist JSON."""
    checklist_file = Path(checklist_path)
    stored = json.loads(checklist_file.read_text(encoding="utf-8"))
    fresh = report_to_jsonable(run_review(evidence_path))
    diffs = _diff_json(stored, fresh)
    return not diffs, diffs, fresh


def check_verdict(check: dict[str, Any]) -> str:
    """Return a compact verdict label for a check result (including nested C5)."""
    detail = check["detail"]
    if check["kind"] == "mixed_precision":
        return f"same={detail['same_source']['verdict']}; cross={detail['cross_source']['verdict']}"
    if check["kind"] == "nsdate_object_reference":
        return "nsdate_reference_verified" if detail.get("verified") else "nsdate_reference_failed"
    return str(detail.get("verdict", "unknown"))


def zh_bool(value: bool) -> str:
    """Render a boolean as Chinese for the human checklist."""
    return "是" if value else "否"


def _approx_ns(fraction_text_value: str, digits: int = 3) -> str:
    return f"{float(Fraction(fraction_text_value)):.{digits}f}"


def _interval_lines(interval: dict[str, Any] | None, indent: str = "  ") -> list[str]:
    if interval is None:
        return [f"{indent}- 来源精度：**未提供**（无法构造不确定区间）"]
    return [
        f"{indent}- 精度区间（{interval['rule']}）：`{interval['lo_iso']}` → `{interval['hi_iso']}`"
        f"（精确 ns：`{interval['lo_ns']}` / `{interval['hi_ns']}`）",
        f"{indent}- 精度依据：{interval['basis']}",
    ]


def _render_check_detail(check: dict[str, Any]) -> list[str]:
    detail = check["detail"]
    kind = check["kind"]
    lines: list[str] = []

    if kind == "same_source_raw_order":
        lines += [
            f"  - 原值：`{detail['a']} = {detail['raw_a']}` {detail['raw_unit']}；"
            f"`{detail['b']} = {detail['raw_b']}` {detail['raw_unit']}",
            f"  - 原单位差：`{detail['delta_native_units']}` 个编码单位 = `{detail['delta_ns']}` ns"
            f"（≈{_approx_ns(detail['delta_ns'])} ns）",
            f"  - 库 datetime（界面）：`{detail['ui_datetime_a']}` vs `{detail['ui_datetime_b']}`"
            f"（微秒相同：{zh_bool(detail['ui_datetime_equal'])}）",
            f"  - 判定：`{detail['verdict']}` → **{detail['order']}**",
            f"  - 规则：{detail['rule']}",
        ]
    elif kind == "cross_source_interval":
        lines += [
            f"  - 标称点序：`{detail['nominal_order']}`（标称差 `{detail['nominal_delta_ns']}` ns = "
            f"{detail['nominal_delta_human']}；仅为转换点值之差，不构成跨源定论）",
        ]
        lines += [f"  - {detail['a']} 区间："] + _interval_lines(detail["interval_a"], "    ")
        lines += [f"  - {detail['b']} 区间："] + _interval_lines(detail["interval_b"], "    ")
        verdict = detail["verdict"]
        if verdict == "overlap_intersection_only":
            inter = detail["intersection"]
            lines += [
                f"  - 相交区间：`{inter['lo_iso']}` → `{inter['hi_iso']}`"
                f"（精确 ns `{inter['lo_ns']}` → `{inter['hi_ns']}`，"
                f"宽 `{inter['width_ns']}` ns；{inter['width_human']}）",
                f"  - 结论：**跨源先后不可判，只能给出相交区间**；{detail['rule']}",
            ]
        elif verdict.startswith("ordered_"):
            lines += [
                f"  - 不相交间隔下界：`{detail['gap_ns']}` ns（{detail['gap_human']}）",
                f"  - 区间位置：{detail['gap_iso_span']}",
                f"  - 结论：**跨源先后可判**（`{verdict}`）；{detail['rule']}",
            ]
        else:
            lines += [
                f"  - 缺失精度的记录：{', '.join(detail['missing_precision_records'])}",
                f"  - 结论：**不能构造相交区间、不能定论跨源先后**；{detail['rule']}",
            ]
    elif kind == "nsdate_object_reference":
        lines.append("  - 引用链（重放自 plist 与 `NSKeyedArchiver`）：")
        for hop in detail["reference_chain"]:
            uid_text = f"UID({hop['uid']})" if hop["uid"] is not None else "—"
            lines.append(
                f"    - {hop['hop']}: `{hop['location']}` = {uid_text} "
                f"→ {hop['resolves_to']}；{hop['detail']}"
            )
        lines += [
            f"  - plist 中 `NS.time = {detail['plist_ns_time']!r}`；"
            f"证据 JSON 原值 `{detail['evidence_raw']!r}`；"
            f"原值一致：{zh_bool(detail['raw_value_matches_evidence'])}",
            f"  - 库入口解析 datetime：`{detail['library_datetime_iso']}`；"
            f"独立复算：`{detail['recomputed_datetime_iso']}`；"
            f"一致：{zh_bool(detail['datetime_matches_recompute'])}",
            f"  - 解析路径：{detail['entry_path']}；类名 `{detail['expected_classname']}`，"
            f"记录号 `{detail['expected_record_id']}`；整链验证：**{zh_bool(detail['verified'])}**",
        ]
    elif kind == "mixed_precision":
        same = detail["same_source"]
        cross = detail["cross_source"]
        cross_a_interval = (
            "未提供"
            if cross["interval_a"] is None
            else f"{cross['interval_a']['lo_iso']} → {cross['interval_a']['hi_iso']}"
        )
        lines += [
            "  - 同源子检查 FT-Z1 ↔ FT-Z2（双方均无来源精度）：",
            f"    - 原值 `{same['raw_a']}` vs `{same['raw_b']}`，差 `{same['delta_ns']}` ns；"
            f"界面 datetime 相同：{zh_bool(same['ui_datetime_equal'])}",
            f"    - 判定：`{same['verdict']}` → **{same['order']}**（精度缺失不影响同源原值判序）",
            "  - 跨源子检查 FT-Z1 ↔ NS-D：",
            f"    - FT-Z1 区间：{cross_a_interval}",
            f"    - NS-D 区间：{cross['interval_b']['lo_iso']} → {cross['interval_b']['hi_iso']}",
            f"    - 标称点序：`{cross['nominal_order']}`（{cross['nominal_delta_human']}）；判定：`{cross['verdict']}`",
            "    - 结论：无精度一方使跨源比较降级为标称点序；可保留的判断见第 5 节。",
        ]
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    """Render the human-readable review checklist from a JSON-safe report."""
    lines: list[str] = []
    lines.append("# 两条调查时间线合并前 · 时间戳可复算审阅清单（原型）")
    lines.append("")
    lines.append(f"- 清单 schema：`{report['schema']}`")
    lines.append(f"- 总体结论：**{'全部审阅项通过 ✅' if report['all_verified'] else '存在未通过项 ❌，见下'}**")
    lines.append("- 重开/重算命令：`.venv/bin/python -m timeline_merge.cli reopen --check`（在仓库根目录执行）")
    lines.append("- 重新生成命令：`.venv/bin/python -m timeline_merge.cli build`")
    tooling = report["tooling"]
    lines.append(
        f"- 工具：Python {tooling['python']} / dissect.util {tooling['dissect_util']}；"
        f"入口 `{tooling['entries']}`"
    )
    lines.append(
        f"- 输入完整性：`evidence/evidence.json` sha256 `{report['inputs']['evidence']['sha256'][:16]}…`；"
        f"`evidence/nsdate_reference.plist` sha256 `{report['inputs']['plist']['sha256'][:16]}…`"
        "（完整哈希见 `review/checklist.json`，重开时逐字段比对）"
    )
    lines.append("")

    lines.append("## 1. 采用的纪元与入口")
    lines.append("")
    lines.append("| 键 | 纪元（UTC） | 相对 Unix 纪元偏移 | 原单位 | 库入口 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for epoch in report["epochs"]:
        lines.append(
            f"| `{epoch['key']}` | `{epoch['epoch_iso']}` | {epoch['unix_offset_seconds']} s "
            f"| {epoch['raw_unit']} | `{epoch['entry']}` |"
        )
    lines.append("")
    lines.append(
        "说明：`datetime` 仍是界面层类型——本清单表格与每条记录的 `ui_datetime_iso` / `ui_display` "
        "都直接来自库入口返回的 aware `datetime`；原型新增的是原值、纪元、转换残差与精度区间。"
    )
    lines.append("")

    lines.append("## 2. 逐记录证明（纪元 · 原值 · 转换精度）")
    lines.append("")
    lines.append("| 记录 | 时间线 | 来源 | 格式 | 原值（原单位） | 界面 datetime（库入口，UTC） |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for record in report["records"]:
        lines.append(
            f"| `{record['id']}` | `{record['timeline']}` | {record['source_label']} "
            f"| {record['format']}（{record['epoch_key']}） | `{record['raw_repr']}` | `{record['ui_datetime_iso']}` |"
        )
    lines.append("")
    for record in report["records"]:
        precision = record["conversion_precision"]
        native_ns = precision["encoding_native_resolution_ns"]
        residual_ns = precision["datetime_discarded_residual_ns"]
        lines.append(f"### `{record['id']}` — {record['description']}")
        lines.append("")
        lines.append(
            f"- 采用纪元：`{record['epoch_iso']}`；入口：`{record['entry']}`；"
            f"独立整数/分数复算与库入口一致：{zh_bool(record['library_crosscheck'])}"
        )
        lines.append(f"- 原值与原单位：`{record['raw_repr']}` / {record['raw_unit']}")
        lines.append(f"- 界面用 datetime：`{record['ui_display']}`（标准库 `datetime`，仍供界面使用）")
        lines.append(
            f"- 转换精度：库返回 {precision['library_resolution']}；原值原生分辨率 "
            f"`{native_ns}` ns（≈{_approx_ns(native_ns)} ns）；datetime 向下取整残差 "
            f"`{residual_ns}` ns（≈{_approx_ns(residual_ns)} ns；{precision['datetime_discarded_residual']}）"
        )
        lines.append(f"- 转换精度说明：{precision['note']}")
        interval = record["precision_interval"]
        if interval is None:
            lines.append("- 来源精度：**来源资料未提供** → 跨源比较不构造区间。")
        else:
            lines.append(
                f"- 来源精度区间（{interval['rule']}）：`{interval['lo_iso']}` → `{interval['hi_iso']}`；"
                f"依据：{interval['basis']}"
            )
        if record.get("object_reference"):
            ref = record["object_reference"]
            lines.append(f"- 对象引用：`{ref['chain_description']}`；夹具 `{ref['plist_path']}`")
        lines.append("")

    lines.append("## 3. 审阅项与证明")
    lines.append("")
    for check in report["checks"]:
        box = "[x]" if check["verified"] else "[ ]"
        verdict = check_verdict(check)
        lines.append(
            f"- {box} **{check['id']} {check['title']}** — 复算判定 `{verdict}`，"
            f"核对通过：{zh_bool(check['verified'])}"
        )
        lines.append(f"  - 待证结论：{check['claim']}")
        lines.extend(_render_check_detail(check))
        lines.append("")

    lines.append("## 4. 判序规则（合并两条时间线前的口径）")
    lines.append("")
    lines.append(
        "- **同源、同纪元、同单位**：直接比较原值（FILETIME 整数 tick；NSDate double 用精确分数）。"
        "原值不同则编码时刻先后确定，即使库 `datetime` 被截断到同一微秒（C1、C5 同源子检查）。"
        "原值完全相等时只能记为 `raw_equal_indistinguishable`。"
    )
    lines.append(
        "- **跨源且双方都有来源精度区间**：把每条记录映射到 UTC 轴上的不确定区间后比较——"
        "区间相交 → `overlap_intersection_only`，先后不可判，合并只能采用相交区间（C2）；"
        "区间不相交 → 可按区间位置定序，并给出间隔下界（C3）。"
    )
    lines.append(
        "- **跨源但任一方缺少精度**：不臆造误差带，输出 `undecidable_precision_missing`，"
        "只保留库转换的标称点序供人工复核（C5 跨源子检查）。"
    )
    lines.append(
        "- **界面层不变**：所有展示仍使用 `wintimestamp` / `cocoatimestamp` 返回的 aware `datetime`；"
        "原值、残差与区间只服务于合并判定与审计，不替换界面数据。"
    )
    lines.append("")

    lines.append("## 5. 来源资料未提供精度时可保留的判断")
    lines.append("")
    lines.append(
        "1. **纪元与换算可复算**：采用哪个纪元、原值是什么、原单位是什么，全部冻结在 "
        "`evidence/evidence.json` 与本清单 JSON 中，任何人重跑 `reopen` 都得到同一结果。"
    )
    lines.append(
        "2. **转换精度可审计**：库 `datetime` 的微秒向下取整丢弃了多少原值残差（如 FILETIME 的 "
        "`raw % 10` 个 100ns tick、NSDate double 的 ULP 与取整残差）有精确记录。"
    )
    lines.append(
        "3. **同源先后仍可判**：只要来源是同一单调编码（同一格式/纪元/单位），原值大小就是编码时刻顺序；"
        "C1 与 C5 两对同微秒 FILETIME 都证明了这一点——即便来源资料完全没有精度声明。"
    )
    lines.append(
        "4. **跨源只保留标称点序**：没有精度/时钟误差边界时，不能证明跨源先后，也不能给出相交区间；"
        "标称顺序应标注“未经精度约束”，不得在合并结果中写成确定先后。"
    )
    lines.append(
        "5. **格式原生分辨率只是编码下限**：FILETIME 的 100ns、NSDate double 在该量级约 119ns ULP "
        "是格式位形分辨率，不等于来源的真实精度；不能拿它替代来源精度声明。"
    )
    lines.append(
        "6. **补救路径**：取得时钟同步、时区、量化方式或同一事件的跨源锚点后，补登精度规格并重跑 "
        "`build` + `reopen --check`，清单结论随之更新且新旧 JSON 可逐字段比对。"
    )
    lines.append("")

    lines.append("## 6. 复算与审阅操作")
    lines.append("")
    lines.append("```sh")
    lines.append("# 1) （可选）从 evidence.json 的 NS-D 原值重新生成二进制 NSKeyedArchiver 夹具")
    lines.append(".venv/bin/python scripts/make_nsdate_fixture.py")
    lines.append("# 2) 生成审阅清单（review/checklist.json + review/checklist.md）")
    lines.append(".venv/bin/python -m timeline_merge.cli build")
    lines.append("# 3) 重开清单：从证据与 plist 重算并与已存 JSON 逐字段比对")
    lines.append(".venv/bin/python -m timeline_merge.cli reopen --check")
    lines.append("# 4) 界面层 datetime 视图（库入口返回值）")
    lines.append(".venv/bin/python -m timeline_merge.cli ui")
    lines.append("# 5) 库自带的 NSKeyedArchiver 转储也可直接核对对象引用")
    lines.append(".venv/bin/dump-nskeyedarchiver evidence/nsdate_reference.plist")
    lines.append("```")
    lines.append("")

    lines.append("## 7. 人工复核签认")
    lines.append("")
    lines.append("- [ ] 已核对 `evidence/source_notes.md` 的精度声明与 `evidence/evidence.json` 一致")
    lines.append("- [ ] 已重跑 `reopen --check` 且退出码为 0")
    lines.append("- [ ] 已确认 C2 相交区间被采纳为跨源合并约束、未强行排序")
    lines.append("- [ ] 审阅人：______________ 日期：______________")
    lines.append("")
    return "\n".join(lines)
