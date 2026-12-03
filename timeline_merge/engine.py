"""可复算的时间戳转换与判序引擎。

设计口径（与 ``timeline_merge/README.md`` 一致）：

1. 转换只走 ``dissect.util.ts`` 的公开入口 :func:`ts.wintimestamp` /
   :func:`ts.cocoatimestamp`，返回的 ``datetime`` 继续供界面使用。
2. 引擎另用整数 / :class:`fractions.Fraction` 在原单位轴上独立复算，
   并断言与库入口的微秒向下取整结果一致；纪元偏移直接取自 ``ts.EPOCH_*``。
3. “转换精度”记录库 ``datetime`` 相对原值丢弃的残差（FILETIME 的 100 ns
   tick 残差、NSDate double 的 ULP 与微秒取整残差）。
4. “来源精度”来自证据中的来源说明，构造 UTC 轴上的不确定区间：
   - ``plus_minus``：``[原值精确点 - δ, 原值精确点 + δ]``
   - ``floor_cell``：原值是向下取整槽位，真实时刻落在 ``[槽位, 槽位 + step)``
5. 同源记录直接比较原单位整数/分数值即可判明编码值先后（即使界面微秒相同）；
   跨源记录只有在双方都有来源精度区间时才能比较：区间相交则结论仅为相交
   区间，区间不相交才可定序；任一方缺少精度则只能保留标称点序。
"""

from __future__ import annotations

import json
import math
import platform
import sys
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from dissect.util import ts

from .evidence import REPO_ROOT, resolve_plist_path, sha256_file

# 格式纪元到 Unix 纪元的正向间隔（秒）：FILETIME 轴在 1601，需减去；
# Cocoa 轴在 2001，需加上。方向与 ts.py 中 EPOCH_* 的定义保持一致。
WIN_EPOCH_OFFSET_SECONDS = (ts.EPOCH_UNIX - ts.EPOCH_WINDOWS) // ts.SECOND
COCOA_EPOCH_OFFSET_SECONDS = (ts.EPOCH_COCOA - ts.EPOCH_UNIX) // ts.SECOND
NANOSECONDS_PER_SECOND = 10**9
NANOSECONDS_PER_MICROSECOND = 1000


@dataclass(frozen=True)
class Interval:
    """UTC 轴上的不确定区间，边界为自 Unix 纪元起的精确纳秒分数。"""

    lo_ns: Fraction
    hi_ns: Fraction
    rule: str
    basis: str

    def to_json(self) -> dict[str, Any]:
        return {
            "lo_ns": fraction_text(self.lo_ns),
            "hi_ns": fraction_text(self.hi_ns),
            "lo_iso": nanoseconds_to_iso(self.lo_ns),
            "hi_iso": nanoseconds_to_iso(self.hi_ns),
            "rule": self.rule,
            "basis": self.basis,
        }


def fraction_text(value: Fraction) -> str:
    """Serialize a :class:`Fraction` exactly (``"600"`` or ``"1/3"``)."""
    return str(value)


def fraction_from_text(text: str) -> Fraction:
    """Parse a fraction serialized by :func:`fraction_text`."""
    return Fraction(text)


def decimal_fraction_seconds(value: Any) -> Fraction:
    """Convert a JSON decimal number/string to an exact decimal :class:`Fraction`."""
    return Fraction(str(value))


def nanoseconds_to_iso(value_ns: Fraction) -> str:
    """Render an exact nanosecond fraction as a floor-to-microsecond UTC ISO string."""
    microseconds = value_ns // NANOSECONDS_PER_MICROSECOND
    dt = ts.EPOCH_UNIX + ts.MICROSECOND * microseconds
    return dt.isoformat().replace("+00:00", "Z")


def nanoseconds_to_display(value_ns: Fraction) -> str:
    """Render with microsecond precision in ``YYYY-MM-DD HH:MM:SS.ffffff`` form."""
    return nanoseconds_to_iso(value_ns).replace("T", " ").replace("Z", " UTC")


def tooling_info() -> dict[str, str]:
    """Return deterministic tool versions recorded in every checklist."""
    try:
        from importlib.metadata import version

        dissect_version = version("dissect.util")
    except Exception:  # pragma: no cover - 元数据缺失时的兜底
        dissect_version = "unknown"
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "dissect_util": dissect_version,
        "entries": "dissect.util.ts.wintimestamp; dissect.util.ts.cocoatimestamp; dissect.util.plist.NSKeyedArchiver",
    }


def convert_record(record: dict[str, Any]) -> dict[str, Any]:
    """Convert one evidence record through the dissect.util entry and recompute exactly.

    The returned mapping keeps live ``datetime``/``Fraction`` objects for in-process
    reasoning; :func:`report_to_jsonable` turns it into the stored proof shape.
    """
    record_format = record["format"]
    entry = record["entry"]

    if record_format == "FILETIME":
        raw_int = int(record["raw"])
        ui_dt = ts.wintimestamp(raw_int)
        exact_ns = Fraction(raw_int * 100 - WIN_EPOCH_OFFSET_SECONDS * NANOSECONDS_PER_SECOND)
        ui_ns = (raw_int // 10) * NANOSECONDS_PER_MICROSECOND - WIN_EPOCH_OFFSET_SECONDS * NANOSECONDS_PER_SECOND
        residual_ns = Fraction((raw_int % 10) * 100)
        native_resolution_ns = Fraction(100)
        raw_repr = str(raw_int)
        conversion_precision = {
            "entry": entry,
            "raw_unit": record["raw_unit"],
            "encoding_native_resolution_ns": fraction_text(native_resolution_ns),
            "library_return_type": "datetime (timezone-aware UTC)",
            "library_resolution": "microsecond，wintimestamp 以 raw // 10 向下取整",
            "datetime_discarded_residual_ns": fraction_text(residual_ns),
            "datetime_discarded_residual": "raw % 10 个 100ns tick，每个 tick 100 ns",
            "note": "原值保留 100ns 刻度；界面 datetime 只到微秒，同微秒内的 tick 差在界面上不可见。",
        }
        crosscheck_dt = ts.EPOCH_UNIX + ts.MICROSECOND * (exact_ns // NANOSECONDS_PER_MICROSECOND)

    elif record_format == "NSDATE":
        raw_float = float(record["raw"])
        ui_dt = ts.cocoatimestamp(raw_float)
        exact_ns = Fraction(raw_float) * NANOSECONDS_PER_SECOND + COCOA_EPOCH_OFFSET_SECONDS * NANOSECONDS_PER_SECOND
        ui_microseconds = (ui_dt - ts.EPOCH_UNIX) // ts.MICROSECOND
        ui_ns = ui_microseconds * NANOSECONDS_PER_MICROSECOND
        residual_ns = exact_ns - Fraction(ui_ns)
        float_ulp_ns = Fraction(math.ulp(raw_float)) * NANOSECONDS_PER_SECOND
        native_resolution_ns = float_ulp_ns
        raw_repr = repr(raw_float)
        conversion_precision = {
            "entry": entry,
            "raw_unit": record["raw_unit"],
            "encoding_native_resolution_ns": fraction_text(float_ulp_ns),
            "library_return_type": "datetime (timezone-aware UTC)",
            "library_resolution": "microsecond，cocoatimestamp 用精确有理数把 float*1e6 向下取整",
            "datetime_discarded_residual_ns": fraction_text(residual_ns),
            "datetime_discarded_residual": "double 精确位形相对微秒向下取整点的零头",
            "double_ulp_seconds": repr(math.ulp(raw_float)),
            "note": "NSDate 原值是 double；在 2026 年量级其 ULP 约 119 ns，库入口再向下取整到微秒。",
        }
        crosscheck_dt = ts.EPOCH_UNIX + ts.MICROSECOND * (exact_ns // NANOSECONDS_PER_MICROSECOND)

    else:  # pragma: no cover - 证据校验
        raise ValueError(f"Unsupported format {record_format!r} for record {record['id']}")

    if crosscheck_dt != ui_dt:
        raise AssertionError(
            f"独立复算与库入口不一致: {record['id']} entry={ui_dt.isoformat()} recomputed={crosscheck_dt.isoformat()}"
        )

    return {
        "id": record["id"],
        "format": record_format,
        "raw": record["raw"],
        "raw_repr": raw_repr,
        "epoch_key": record["epoch_key"],
        "epoch_iso": ts.EPOCH_WINDOWS.isoformat().replace("+00:00", "Z")
        if record["epoch_key"] == "WINDOWS"
        else ts.EPOCH_COCOA.isoformat().replace("+00:00", "Z"),
        "ui_datetime": ui_dt,
        "ui_datetime_iso": ui_dt.isoformat().replace("+00:00", "Z"),
        "ui_display": ui_dt.strftime("%Y-%m-%d %H:%M:%S.%f") + " UTC",
        "exact_unix_ns": exact_ns,
        "ui_unix_ns": Fraction(ui_ns),
        "native_resolution_ns": native_resolution_ns,
        "conversion_precision": conversion_precision,
        "library_crosscheck": True,
    }


def resolve_precision(
    record: dict[str, Any], sources: dict[str, dict[str, Any]]
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Resolve the source-provided precision spec for a record.

    Returns the normalized spec (with exact :class:`Fraction` width) or ``None``
    when the source material provides no precision statement.
    """
    source = sources[record["source_id"]]
    spec = source.get("precision")
    if not spec:
        return None, source
    return {
        "kind": spec["kind"],
        "width_ns": decimal_fraction_seconds(spec["value_seconds"]) * NANOSECONDS_PER_SECOND,
        "basis": spec.get("basis", source.get("precision_basis", "")),
        "value_seconds": spec["value_seconds"],
    }, source


def build_interval(conversion: dict[str, Any], precision: dict[str, Any] | None) -> Interval | None:
    """Build the source-precision uncertainty interval on the UTC nanosecond axis."""
    if precision is None:
        return None
    center = conversion["exact_unix_ns"]
    width = precision["width_ns"]
    if precision["kind"] == "plus_minus":
        return Interval(center - width, center + width, "plus_minus", precision["basis"])
    if precision["kind"] == "floor_cell":
        return Interval(center, center + width, "floor_cell", precision["basis"])
    raise ValueError(f"Unknown precision kind {precision['kind']!r}")


def raw_order_comparison(
    record_a: dict[str, Any],
    record_b: dict[str, Any],
    conversion_a: dict[str, Any],
    conversion_b: dict[str, Any],
) -> dict[str, Any]:
    """Compare two records from the same source on their raw encoding axis."""
    if record_a["source_id"] != record_b["source_id"]:
        raise ValueError(
            f"raw 判序只适用于同源记录: {record_a['id']}@{record_a['source_id']} vs "
            f"{record_b['id']}@{record_b['source_id']}"
        )

    if record_a["format"] == "FILETIME" and record_b["format"] == "FILETIME":
        value_a = Fraction(int(record_a["raw"]))
        value_b = Fraction(int(record_b["raw"]))
        unit_ns = Fraction(100)
        unit_label = "100ns tick"
        raw_a_json: Any = int(record_a["raw"])
        raw_b_json = int(record_b["raw"])
    else:
        value_a = Fraction(float(record_a["raw"]))
        value_b = Fraction(float(record_b["raw"]))
        unit_ns = Fraction(NANOSECONDS_PER_SECOND)
        unit_label = "second (double)"
        raw_a_json = record_a["raw"]
        raw_b_json = record_b["raw"]

    delta_units = value_b - value_a
    delta_ns = delta_units * unit_ns
    if value_a == value_b:
        verdict = "raw_equal_indistinguishable"
        order = "equal"
    elif value_a < value_b:
        verdict = "raw_order_proven"
        order = f"{record_a['id']}_before_{record_b['id']}"
    else:
        verdict = "raw_order_proven"
        order = f"{record_b['id']}_before_{record_a['id']}"

    ui_equal = conversion_a["ui_datetime_iso"] == conversion_b["ui_datetime_iso"]
    return {
        "kind": "same_source_raw_order",
        "a": record_a["id"],
        "b": record_b["id"],
        "source_id": record_a["source_id"],
        "raw_unit": unit_label,
        "raw_a": raw_a_json,
        "raw_b": raw_b_json,
        "raw_repr_a": conversion_a["raw_repr"],
        "raw_repr_b": conversion_b["raw_repr"],
        "delta_native_units": fraction_text(delta_units),
        "delta_ns": fraction_text(delta_ns),
        "order": order,
        "verdict": verdict,
        "ui_datetime_equal": ui_equal,
        "ui_datetime_a": conversion_a["ui_datetime_iso"],
        "ui_datetime_b": conversion_b["ui_datetime_iso"],
        "rule": "同源、同纪元、同单位的单调编码：直接比较原值；原值不同则编码时刻先后确定，"
        "与界面 datetime 是否截断到同一微秒无关。",
    }


def cross_source_comparison(
    record_a: dict[str, Any],
    record_b: dict[str, Any],
    conversion_a: dict[str, Any],
    conversion_b: dict[str, Any],
    interval_a: Interval | None,
    interval_b: Interval | None,
) -> dict[str, Any]:
    """Compare records from different sources via precision intervals."""
    center_a = conversion_a["exact_unix_ns"]
    center_b = conversion_b["exact_unix_ns"]
    if center_a == center_b:
        nominal_order = "equal_nominal"
    elif center_a < center_b:
        nominal_order = f"{record_a['id']}_nominal_before_{record_b['id']}"
    else:
        nominal_order = f"{record_b['id']}_nominal_before_{record_a['id']}"

    result: dict[str, Any] = {
        "kind": "cross_source_interval",
        "a": record_a["id"],
        "b": record_b["id"],
        "source_a": record_a["source_id"],
        "source_b": record_b["source_id"],
        "nominal_order": nominal_order,
        "nominal_delta_ns": fraction_text(center_b - center_a),
        "nominal_delta_human": f"{float(center_b - center_a) / 1_000_000:+.6f} ms",
        "interval_a": interval_a.to_json() if interval_a else None,
        "interval_b": interval_b.to_json() if interval_b else None,
    }

    if interval_a is None or interval_b is None:
        missing = [record_a["id"] if interval_a is None else None, record_b["id"] if interval_b is None else None]
        result.update(
            verdict="undecidable_precision_missing",
            missing_precision_records=[item for item in missing if item],
            rule="至少一方来源资料未提供精度，无法构造有界不确定区间；跨源先后不能定论，"
            "只能保留库转换给出的标称点序供人工复核。",
        )
        return result

    overlap_lo = max(interval_a.lo_ns, interval_b.lo_ns)
    overlap_hi = min(interval_a.hi_ns, interval_b.hi_ns)

    if overlap_lo <= overlap_hi:
        result.update(
            verdict="overlap_intersection_only",
            intersection={
                "lo_ns": fraction_text(overlap_lo),
                "hi_ns": fraction_text(overlap_hi),
                "width_ns": fraction_text(overlap_hi - overlap_lo),
                "lo_iso": nanoseconds_to_iso(overlap_lo),
                "hi_iso": nanoseconds_to_iso(overlap_hi),
                "width_human": f"{float(overlap_hi - overlap_lo) / 1000:.3f} 微秒（精确分数见 lo_ns/hi_ns）",
            },
            rule="两个来源的精度区间相交：任一记录的真实时刻都可能落在交叠带内，跨源先后不可判；"
            "合并时只能采用相交区间作为共同时间约束。",
        )
    elif interval_a.hi_ns < interval_b.lo_ns:
        gap = interval_b.lo_ns - interval_a.hi_ns
        result.update(
            {
                "verdict": "ordered_a_before_b_disjoint",
                "gap_ns": fraction_text(gap),
                "gap_human": f"{float(gap) / 1_000_000_000:.6f} s（{float(gap) / 1_000_000:.3f} ms）",
                "gap_iso_span": f"{nanoseconds_to_iso(interval_a.hi_ns)} < {nanoseconds_to_iso(interval_b.lo_ns)}",
                "rule": "两个精度区间不相交且 A 完全在 B 之前：跨源先后可判，间隔下界为 gap_ns。",
            }
        )
    else:
        gap = interval_a.lo_ns - interval_b.hi_ns
        result.update(
            {
                "verdict": "ordered_b_before_a_disjoint",
                "gap_ns": fraction_text(gap),
                "gap_human": f"{float(gap) / 1_000_000_000:.6f} s（{float(gap) / 1_000_000:.3f} ms）",
                "gap_iso_span": f"{nanoseconds_to_iso(interval_b.hi_ns)} < {nanoseconds_to_iso(interval_a.lo_ns)}",
                "rule": "两个精度区间不相交且 B 完全在 A 之前：跨源先后可判，间隔下界为 gap_ns。",
            }
        )
    return result


def resolve_nsdate_reference(evidence: dict[str, Any], plist_path: Path) -> dict[str, Any]:
    """Resolve the NSDate through its NSKeyedArchiver object-reference chain.

    Uses ``dissect.util.plist.NSKeyedArchiver`` (which routes NSDate to
    ``cocoatimestamp``) for the library path, and a raw ``plistlib`` walk of the
    ``$objects`` UID graph to record the exact reference hops and original value.
    """
    import plistlib

    from dissect.util.plist import NSKeyedArchiver

    record = next(record for record in evidence["records"] if record["id"] == "NS-D")
    reference_spec = record["object_reference"]

    plist_bytes = plist_path.read_bytes()
    raw_plist = plistlib.loads(plist_bytes)

    with plist_path.open("rb") as handle:
        archiver = NSKeyedArchiver(handle)
    resolved_dt = archiver["root"].EventDate

    root_uid = raw_plist["$top"][reference_spec["top_key"]]
    root_index = root_uid.data
    root_object = raw_plist["$objects"][root_index]
    date_uid = root_object["EventDate"]
    date_index = date_uid.data
    date_object = raw_plist["$objects"][date_index]
    ns_time = date_object["NS.time"]
    class_uid = date_object["$class"]
    class_index = class_uid.data
    class_object = raw_plist["$objects"][class_index]

    conversion = convert_record(record)
    raw_matches = float(ns_time) == float(record["raw"])
    datetime_matches = resolved_dt == conversion["ui_datetime"]
    plist_display = (
        str(plist_path.relative_to(REPO_ROOT))
        if plist_path.is_relative_to(REPO_ROOT)
        else str(plist_path)
    )

    chain = [
        {"hop": 0, "location": "$top.root", "uid": root_index, "resolves_to": f"$objects[{root_index}]",
         "detail": "顶层 root 是 UID 对象引用"},
        {"hop": 1, "location": f"$objects[{root_index}].EventDate", "uid": date_index,
         "resolves_to": f"$objects[{date_index}]", "detail": "事件记录的 EventDate 字段是 UID 引用"},
        {"hop": 2, "location": f"$objects[{date_index}].$class", "uid": class_index,
         "resolves_to": f"$objects[{class_index}]", "detail": f"类对象 $classname={class_object.get('$classname')!r}"},
        {"hop": 3, "location": f"$objects[{date_index}].NS.time", "uid": None, "resolves_to": "raw double",
         "detail": f"NSDate 原值 NS.time = {ns_time!r}（Cocoa 秒，纪元 2001-01-01 UTC）"},
    ]

    return {
        "check": "nsdate_object_reference",
        "record_id": record["id"],
        "plist_path": plist_display,
        "reference_chain": chain,
        "expected_record_id": root_object.get("recordId"),
        "expected_classname": class_object.get("$classname"),
        "plist_ns_time": ns_time,
        "evidence_raw": record["raw"],
        "library_datetime_iso": resolved_dt.isoformat().replace("+00:00", "Z"),
        "recomputed_datetime_iso": conversion["ui_datetime_iso"],
        "entry_path": "NSKeyedArchiver -> parse_nsdate -> dissect.util.ts.cocoatimestamp",
        "raw_value_matches_evidence": raw_matches,
        "datetime_matches_recompute": datetime_matches,
        "verified": raw_matches and datetime_matches
        and root_object.get("recordId") == reference_spec["expected_record_id"]
        and class_object.get("$classname") == reference_spec["expected_classname"],
    }


def _run_check(
    check: dict[str, Any],
    records: dict[str, dict[str, Any]],
    conversions: dict[str, dict[str, Any]],
    intervals: dict[str, Interval | None],
    sources: dict[str, dict[str, Any]],
    evidence: dict[str, Any],
    plist_path: Path,
) -> dict[str, Any]:
    kind = check["kind"]
    if kind == "same_source_raw_order":
        detail = raw_order_comparison(records[check["a"]], records[check["b"]],
                                      conversions[check["a"]], conversions[check["b"]])
        expected = check.get("expect", {})
        verified = (
            detail["verdict"] == expected.get("verdict", detail["verdict"])
            and detail["order"] == expected.get("order", detail["order"])
            and detail["ui_datetime_equal"] == expected.get("ui_equal", detail["ui_datetime_equal"])
            and detail["delta_ns"] == expected.get("delta_ns", detail["delta_ns"])
        )
    elif kind == "cross_source_interval":
        detail = cross_source_comparison(
            records[check["a"]], records[check["b"]],
            conversions[check["a"]], conversions[check["b"]],
            intervals[check["a"]], intervals[check["b"]],
        )
        expected = check.get("expect", {})
        verified = detail["verdict"] == expected.get("verdict", detail["verdict"])
        if "intersection_hi_iso" in expected and detail.get("intersection"):
            verified = verified and detail["intersection"]["hi_iso"] == expected["intersection_hi_iso"]
        if "intersection_lo_iso_prefix" in expected and detail.get("intersection"):
            verified = verified and detail["intersection"]["lo_iso"].startswith(
                expected["intersection_lo_iso_prefix"]
            )
    elif kind == "nsdate_object_reference":
        detail = resolve_nsdate_reference(evidence, plist_path)
        verified = detail["verified"] and check.get("expect", {}).get("verified", True) is True
    elif kind == "mixed_precision":
        same_pair = check["same_source_pair"]
        cross_pair = check["cross_pair"]
        same_detail = raw_order_comparison(
            records[same_pair[0]], records[same_pair[1]],
            conversions[same_pair[0]], conversions[same_pair[1]],
        )
        cross_detail = cross_source_comparison(
            records[cross_pair[0]], records[cross_pair[1]],
            conversions[cross_pair[0]], conversions[cross_pair[1]],
            intervals[cross_pair[0]], intervals[cross_pair[1]],
        )
        expected = check.get("expect", {})
        verified = (
            same_detail["verdict"] == expected.get("same_verdict", same_detail["verdict"])
            and same_detail["delta_ns"] == expected.get("same_delta_ns", same_detail["delta_ns"])
            and cross_detail["verdict"] == expected.get("cross_verdict", cross_detail["verdict"])
        )
        detail = {"same_source": same_detail, "cross_source": cross_detail}
    else:  # pragma: no cover
        raise ValueError(f"Unknown check kind {kind!r}")

    return {
        "id": check["id"],
        "title": check["title"],
        "claim": check["claim"],
        "kind": kind,
        "verified": bool(verified),
        "detail": detail,
    }


def run_review(evidence_path: str | Path = REPO_ROOT / "evidence" / "evidence.json") -> dict[str, Any]:
    """Run the full prototype review and return a JSON-serializable report."""
    evidence_path = Path(evidence_path)
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    plist_path = resolve_plist_path(evidence, evidence_path)

    sources = {source["id"]: source for source in evidence["sources"]}
    records = {record["id"]: record for record in evidence["records"]}

    conversions = {record_id: convert_record(record) for record_id, record in records.items()}
    precisions: dict[str, dict[str, Any] | None] = {}
    intervals: dict[str, Interval | None] = {}
    for record_id, record in records.items():
        precision, _source = resolve_precision(record, sources)
        precisions[record_id] = precision
        intervals[record_id] = build_interval(conversions[record_id], precision)

    check_results = [
        _run_check(check, records, conversions, intervals, sources, evidence, plist_path)
        for check in evidence["checks"]
    ]

    report = {
        "schema": "timeline-merge-review/v1",
        "title": evidence["title"],
        "scenario": evidence.get("description", ""),
        "anchor_utc": evidence.get("anchor_utc"),
        "tooling": tooling_info(),
        "inputs": {
            "evidence": {
                "path": str(evidence_path.relative_to(REPO_ROOT))
                if evidence_path.is_relative_to(REPO_ROOT)
                else str(evidence_path),
                "sha256": sha256_file(evidence_path),
            },
            "plist": {
                "path": str(plist_path.relative_to(REPO_ROOT))
                if plist_path.is_relative_to(REPO_ROOT)
                else str(plist_path),
                "sha256": sha256_file(plist_path),
            },
        },
        "epochs": evidence["epochs"],
        "sources": evidence["sources"],
        "records": [_record_proof(conversions[record_id], records[record_id], sources,
                                  precisions[record_id], intervals[record_id])
                    for record_id in records],
        "checks": check_results,
        "all_verified": all(check["verified"] for check in check_results),
    }
    return report


def _record_proof(
    conversion: dict[str, Any],
    record: dict[str, Any],
    sources: dict[str, dict[str, Any]],
    precision: dict[str, Any] | None,
    interval: Interval | None,
) -> dict[str, Any]:
    """Build the JSON-safe per-record proof (epoch + raw + conversion precision)."""
    return {
        "id": record["id"],
        "timeline": record["timeline"],
        "source_id": record["source_id"],
        "source_label": sources[record["source_id"]]["label"],
        "description": record.get("description", ""),
        "format": record["format"],
        "epoch_key": record["epoch_key"],
        "epoch_iso": conversion["epoch_iso"],
        "entry": record["entry"],
        "raw": record["raw"],
        "raw_repr": conversion["raw_repr"],
        "raw_unit": record["raw_unit"],
        "ui_datetime_iso": conversion["ui_datetime_iso"],
        "ui_display": conversion["ui_display"],
        "exact_unix_ns": fraction_text(conversion["exact_unix_ns"]),
        "conversion_precision": conversion["conversion_precision"],
        "library_crosscheck": conversion["library_crosscheck"],
        "source_precision": None
        if precision is None
        else {
            "kind": precision["kind"],
            "value_seconds": precision["value_seconds"],
            "width_ns": fraction_text(precision["width_ns"]),
            "basis": precision["basis"],
        },
        "precision_interval": interval.to_json() if interval else None,
        "object_reference": record.get("object_reference"),
    }


def report_to_jsonable(report: dict[str, Any]) -> dict[str, Any]:
    """The report from :func:`run_review` is already JSON-safe; this is an explicit hook."""
    return json.loads(json.dumps(report, ensure_ascii=False, default=str))
