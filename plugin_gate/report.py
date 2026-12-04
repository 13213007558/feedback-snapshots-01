"""Human-readable rendering of a review report for the console and logs."""

from __future__ import annotations

from .model import ReviewReport, short_fp


def _load_line(label: str, evidence) -> list[str]:
    if evidence is None:
        return [f"    - {label}: 未加载（门禁未授权）"]
    return [
        f"    - {label}: marker={evidence.marker_repr} "
        f"module={evidence.module_name} file={evidence.module_file}",
        f"      authorized={evidence.authorized} purpose={evidence.purpose} "
        f"in_sys.modules={evidence.in_sys_modules}",
    ]


def render_review_text(report: ReviewReport) -> str:
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append(
        f"复核阶段 / review: {report.label}  plan={report.plan_id}  "
        f"receipt_valid={report.receipt_valid}  backend={report.backend}"
    )
    lines.append(f"组 / group: {report.group}  搜索路径 / paths: {report.search_paths}")
    lines.append("-" * 78)
    for review in report.reviews:
        lines.append(
            f"[{review.verdict}] {review.name}  "
            f"dist={review.distribution} group={review.group}"
        )
        lines.append(f"    判定 / verdict_zh: {review.verdict_zh}")
        lines.append(f"    旧计划指向 / plan target : {review.plan_target or '-'}")
        lines.append(f"    新发现指向 / live target: {review.live_target or '-'}")
        lines.append(
            f"    旧证明指纹 / plan fp : {short_fp(review.plan_fingerprint, 24)}"
        )
        lines.append(
            f"    实登记指纹 / live fp: {short_fp(review.live_fingerprint, 24)}"
        )
        lines.append(f"    追查说明 / reason: {review.reason}")
        if review.authorized_load is not None:
            lines.extend(_load_line("授权实际加载 / authorized load", review.authorized_load))
        if review.diagnostic_probe is not None:
            lines.extend(
                _load_line("变更诊断探针 / diagnostic probe", review.diagnostic_probe)
            )
        if review.authorized_load is None and review.diagnostic_probe is None:
            lines.append("    - 实际加载 / load: 无（该项未通过复核，门禁不导入）")
        lines.append("")
    summary = report.summary()
    lines.append("-" * 78)
    lines.append(f"汇总 / summary: {summary}")
    lines.append("=" * 78)
    return "\n".join(lines)
