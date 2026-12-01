"""验收场景：同一对象交替往返两版，并取证注册顺序与缓存隔离。

覆盖任务要求的全部可观察点：

* 同一样例对象（含旧版省略的嵌套字段 ``risk``、显式空值 ``note=None``、
  注册了自定义转换的 ``submitted_at``）交替往返 v1 旧单层 / v2 分段归档；
* 逐键比对 v1 实际写出的键集合与历史命名；
* 比对读回后的缺项语义（缺键 -> ``UNSET``/默认，显式 null -> ``None``，
  旧版省略的 ``risk`` -> ``None``）；
* 比对 v2 分段的准确映射（段路径、共享局部字段名、嵌套对象、自定义时间）；
* 调换一次注册顺序（``v1->v2`` 与 ``v2->v1`` 两个全新 Converter），
  断言两版产物逐字节同构、读回一致；
* 先预热一个版本的 dispatch 缓存，再读另一版本，并用 hook 身份、
  override 规则表与跨规则拒绝用例证明不会复用对方字段规则；
* 附一个“单一共享缓存规则”的对照组，说明串版风险真实存在、本接入如何避开。

运行：
    .venv/bin/python -m approval_versioning.verify
    .venv/bin/python verify_approval_versions.py
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import datetime

import attrs
import cattrs
from cattrs.gen import make_dict_structure_fn, override

from .codec import build_codec
from .models import (
    UNSET,
    Approval,
    ApprovalArchive,
    Approver,
    ApproverRecord,
    RiskAssessment,
    sample_approval,
)

# ---------------------------------------------------------------------------
# 报告收集
# ---------------------------------------------------------------------------


@dataclass
class Report:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    artifacts: dict[str, str] = field(default_factory=dict)

    def section(self, title: str) -> None:
        line = "=" * 78
        print(f"\n{line}\n{title}\n{line}")

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        self.checks.append((name, bool(condition), detail))
        mark = "PASS" if condition else "FAIL"
        suffix = f"  -> {detail}" if detail else ""
        print(f"  [{mark}] {name}{suffix}")
        return bool(condition)

    def artifact(self, key: str, payload: object) -> None:
        text = json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        self.artifacts[key] = text
        print(text)

    @property
    def failures(self) -> list[tuple[str, bool, str]]:
        return [item for item in self.checks if not item[1]]

    def render_summary(self) -> str:
        passed = sum(1 for _, ok, _ in self.checks if ok)
        total = len(self.checks)
        lines = [
            "",
            "#" * 78,
            f"验收检查合计：{passed}/{total} 通过",
        ]
        for name, ok, detail in self.checks:
            if not ok:
                lines.append(f"  [FAIL] {name} {detail}")
        lines.append("#" * 78)
        return "\n".join(lines)


def jsonable(payload: object) -> object:
    """把含 tuple/datetime 等的产物归一为纯 JSON 类型（同时验证可序列化）。"""
    return json.loads(json.dumps(payload, ensure_ascii=False, default=str))


# ---------------------------------------------------------------------------
# 主验收场景
# ---------------------------------------------------------------------------


def run_acceptance() -> Report:
    report = Report()
    obj = sample_approval()

    report.section("0. 样例对象的三个必备要素")
    report.check(
        "包含旧版省略的嵌套字段 risk（非空 RiskAssessment）",
        isinstance(obj.risk, RiskAssessment) and obj.risk.level == "high",
        f"risk={obj.risk!r}",
    )
    report.check(
        "包含一条显式空值 note=None",
        obj.note is None,
        f"note={obj.note!r}",
    )
    report.check(
        "包含已注册自定义转换的字段 submitted_at（aware datetime）",
        isinstance(obj.submitted_at, datetime)
        and obj.submitted_at.utcoffset() is not None,
        f"submitted_at={obj.submitted_at.isoformat()}",
    )
    shared_local_names = {a.name for a in attrs.fields(Approver)}
    td_names = set(ApproverRecord.__annotations__)
    report.check(
        "数组审批人 Approver 与 TypedDict ApproverRecord 共用局部字段名",
        {"person_id", "name", "role"} <= shared_local_names <= td_names
        and {"person_id", "name", "role"} <= td_names,
        f"Approver={sorted(shared_local_names)} / ApproverRecord={sorted(td_names)}",
    )

    # ===== 顺序 A：先注册/构建 v1，再 v2 ===================================
    report.section("1. 注册顺序 A：order=('v1','v2')，构建同一 Converter 环境")
    codec_a = build_codec(order=("v1", "v2"))
    report.check(
        "codec 内只有一个 cattrs.Converter",
        isinstance(codec_a.converter, cattrs.Converter),
    )
    report.check(
        "注册顺序记录为 v1 -> v2", codec_a.order == ("v1", "v2"), str(codec_a.order)
    )
    report.check(
        "公开 DTO 与归档 TypedDict 类型都在同一转换器环境可解析",
        codec_a.converter.get_structure_hook(Approval) is not None
        and codec_a.converter.get_structure_hook(ApprovalArchive) is not None,
    )

    # ===== 2. 旧版实际写出的键 ============================================
    report.section("2. 旧版 v1 实际写出的键（单层、历史命名、省略 risk）")
    v1_raw = codec_a.dump_v1(obj)
    v1_json = jsonable(v1_raw)
    report.artifact("v1_raw", v1_json)

    expected_v1_keys = {
        "approvalId",
        "subject",
        "state",
        "approvers",
        "submittedAt",
        "comment",
    }
    report.check(
        "v1 顶层键集合精确等于旧契约 6 键",
        set(v1_raw) == expected_v1_keys,
        f"actual={sorted(v1_raw)}",
    )
    report.check(
        "v1 不写出旧版省略的嵌套字段 risk（也无 assessment 段）",
        "risk" not in v1_raw and "assessment" not in v1_raw,
    )
    report.check(
        "显式空值以 comment: null 原样写出（键存在且值为 None）",
        "comment" in v1_raw and v1_raw["comment"] is None,
    )
    report.check(
        "自定义 datetime 转换生效为紧凑 UTC 字符串",
        v1_raw["submittedAt"] == "2026-11-30T09:05:30Z",
        str(v1_raw["submittedAt"]),
    )
    v1_approver_keys = [set(item) for item in v1_raw["approvers"]]
    report.check(
        "v1 审批人数组元素使用历史键 uid/displayName/approverRole/badgeTitle",
        v1_approver_keys
        == [
            {"uid", "displayName", "approverRole", "badgeTitle"},
            {"uid", "displayName", "approverRole", "badgeTitle"},
        ],
        str(v1_approver_keys),
    )
    report.check(
        "v1 审批人字段值正确映射（含中文姓名与角色）",
        v1_raw["approvers"][0]["uid"] == "u-1001"
        and v1_raw["approvers"][0]["displayName"] == "林岚"
        and v1_raw["approvers"][0]["approverRole"] == "chair"
        and v1_raw["approvers"][0]["badgeTitle"] == "合规主审"
        and v1_raw["approvers"][1]["badgeTitle"] is None,
    )
    report.check(
        "v1 产物可直接 json.dumps（全部 JSON 原生类型）",
        json.dumps(v1_raw, ensure_ascii=False) != "",
    )

    # ===== 3. 旧版读回后的缺项语义 ========================================
    report.section("3. 旧版 v1 读回：缺项语义与唯一信息损失")
    back_v1 = codec_a.load_v1(v1_raw)
    lossy_target = attrs.evolve(obj, risk=None)
    report.check(
        "v1 往返后除被省略的 risk 外与原对象完全相等（精确的有损边界）",
        back_v1 == lossy_target,
        f"back_v1.risk={back_v1.risk!r}",
    )
    report.check(
        "旧版省略的嵌套字段读回为 DTO 默认 None（不伪造 RiskAssessment）",
        back_v1.risk is None,
    )
    report.check(
        "显式 null 的 comment 读回为 note=None（与缺项不同）", back_v1.note is None
    )
    report.check(
        "自定义转换字段往返恢复为同一 aware datetime",
        back_v1.submitted_at == obj.submitted_at,
    )
    report.check(
        "审批人（含 badge 显式 null）逐字段往返一致", back_v1.approvers == obj.approvers
    )

    v1_missing_comment = {k: v for k, v in v1_raw.items() if k != "comment"}
    back_missing_comment = codec_a.load_v1(v1_missing_comment)
    report.check(
        "v1 载荷缺少 comment 键时读回 UNSET 哨兵（缺项语义，而非 None）",
        back_missing_comment.note is UNSET,
        f"note={back_missing_comment.note!r}",
    )

    # 即使混入新版才有的 risk 键，v1 规则（omit）也不会读取它。
    v1_with_ghost_risk = copy.deepcopy(v1_raw)
    v1_with_ghost_risk["risk"] = {"level": "high", "score": 1, "factors": []}
    back_ghost = codec_a.load_v1(v1_with_ghost_risk)
    report.check(
        "v1 读取规则忽略不属于旧契约的 risk 键（版本规则不串用）",
        back_ghost.risk is None and back_ghost.note is None,
    )

    # ===== 4. 预热 v1 缓存（在任何 v2 读取之前） ==========================
    report.section("4. 预热 v1 转换缓存（重复 dump/load v1）")
    structure_dispatch = codec_a.converter._structure_func.dispatch
    for _ in range(3):
        warmed = codec_a.dump_v1(obj)
        codec_a.load_v1(warmed)
    hits_before = structure_dispatch.cache_info().hits
    for _ in range(2):
        cached_v1_hook = structure_dispatch(codec_a.v1.tag)
    hits_after = structure_dispatch.cache_info().hits
    currsize = structure_dispatch.cache_info().currsize
    report.check(
        "v1 标签 hook 已进入 dispatch lru 且重复命中同一生成函数",
        cached_v1_hook is codec_a.v1.load_fn and hits_after >= hits_before + 2,
        f"cache hits {hits_before} -> {hits_after}, currsize={currsize}",
    )

    # ===== 5. 新版本准确映射 + 读回 =======================================
    report.section("5. 新版本 v2 分段归档的准确映射与无损读回（v1 缓存已热）")
    v2_archive = codec_a.dump_v2(obj)
    v2_json = jsonable(v2_archive)
    report.artifact("v2_archive", v2_json)

    report.check(
        "v2 信封格式与版本号准确",
        v2_archive.get("format") == "approval-archive"
        and v2_archive.get("version") == 2,
    )
    report.check(
        "v2 header 段逐键准确（含自定义时间字符串）",
        v2_json["header"]
        == {
            "approval_id": "AP-2026-1130-007",
            "title": "年度预算外采购审批",
            "status": "approved",
            "submitted_at": "2026-11-30T09:05:30Z",
        },
        json.dumps(v2_json["header"], ensure_ascii=False),
    )
    report.check(
        "v2 people.approvers 保留与 TypedDict 共用的局部字段名且值准确",
        v2_json["people"]["approvers"]
        == [
            {
                "person_id": "u-1001",
                "name": "林岚",
                "role": "chair",
                "badge": "合规主审",
            },
            {"person_id": "u-1002", "name": "陈默", "role": "member", "badge": None},
        ],
        json.dumps(v2_json["people"], ensure_ascii=False),
    )
    report.check(
        "v2 assessment.risk 准确映射旧版省略的嵌套对象",
        v2_json["assessment"]["risk"]
        == {
            "level": "high",
            "score": 82,
            "factors": ["金额超阈值", "跨部门会签"],
        },
        json.dumps(v2_json["assessment"], ensure_ascii=False),
    )
    report.check(
        "v2 decisions.note 以显式 null 落在分段路径上",
        v2_archive["decisions"] == {"note": None},
    )

    # 同一 Converter 的 TypedDict 生成 hook 校验/规范化整个归档图。
    validated = codec_a.validate_archive(v2_archive)
    report.check(
        "归档 TypedDict hook 与公开 DTO hook 在同一 Converter 协同："
        "header.submitted_at 还原为 datetime",
        isinstance(validated["header"]["submitted_at"], datetime)
        and validated["header"]["submitted_at"] == obj.submitted_at,
    )
    report.check(
        "归档图中的 assessment.risk 还原为公开 DTO RiskAssessment",
        isinstance(validated["assessment"]["risk"], RiskAssessment)
        and validated["assessment"]["risk"] == obj.risk,
    )
    report.check(
        "归档图中的审批人元素是 ApproverRecord TypedDict dict",
        isinstance(validated["people"]["approvers"][0], dict)
        and validated["people"]["approvers"][0]["name"] == "林岚",
    )

    record0 = v2_archive["people"]["approvers"][0]
    as_td = codec_a.converter.structure(record0, ApproverRecord)
    as_dto = codec_a.converter.structure(record0, Approver)
    report.check(
        "同一组共用局部字段可分别结构化为 TypedDict 与 attrs DTO，值一致、类型不同",
        isinstance(as_td, dict)
        and isinstance(as_dto, Approver)
        and as_td["name"] == as_dto.name == "林岚"
        and as_td["role"] == as_dto.role == "chair",
    )
    td_hook = codec_a.converter.get_structure_hook(ApproverRecord)
    dto_hook = codec_a.converter.get_structure_hook(Approver)
    report.check(
        "ApproverRecord(TypedDict) 与 Approver(attrs) 的生成 hook 是不同函数",
        td_hook is not dto_hook,
    )

    back_v2 = codec_a.load_v2(v2_archive)
    report.check(
        "v2 往返对同一对象完全无损（含 risk / 显式 null / 自定义时间）", back_v2 == obj
    )

    v2_missing_note = copy.deepcopy(v2_json)
    del v2_missing_note["decisions"]["note"]
    back_v2_missing_note = codec_a.load_v2(v2_missing_note)
    report.check(
        "v2 归档缺少 decisions.note 时读回 UNSET（缺项语义）",
        back_v2_missing_note.note is UNSET,
    )
    v2_missing_risk = copy.deepcopy(v2_json)
    del v2_missing_risk["assessment"]["risk"]
    back_v2_missing_risk = codec_a.load_v2(v2_missing_risk)
    report.check(
        "v2 归档缺少 assessment.risk 时读回 risk=None（默认承接）",
        back_v2_missing_risk.risk is None,
    )

    # 同一对象交替往返两版：偶数轮走 v2（必须无损），奇数轮走 v1
    # （必须落在唯一有损边界：仅旧版省略的 risk 丢失）。
    alternating_ok = True
    chain: list[str] = []
    stable_lossy = attrs.evolve(obj, risk=None)
    for round_index in range(6):
        if round_index % 2 == 0:
            back = codec_a.load_v2(codec_a.dump_v2(obj))
            ok = back == obj
            chain.append(f"round{round_index} v2->{'lossless' if ok else 'MISMATCH'}")
        else:
            back = codec_a.load_v1(codec_a.dump_v1(obj))
            ok = back == stable_lossy
            chain.append(
                f"round{round_index} v1->{'stable_lossy' if ok else 'MISMATCH'}"
            )
        alternating_ok = alternating_ok and ok
    report.check(
        "同一对象交替往返 6 轮（v2/v1 交替）：v2 始终无损、v1 始终仅丢 risk",
        alternating_ok,
        "; ".join(chain),
    )

    # 有状态跨格式链：v2 保住完整对象；一旦经过 v1，risk 永久回落为默认，
    # 之后再在两版间交替都稳定在该有损状态（显式 null 与自定义字段不受影响）。
    current = codec_a.load_v2(codec_a.dump_v2(obj))
    after_v1 = codec_a.load_v1(codec_a.dump_v1(current))
    after_v2_then_v1 = codec_a.load_v1(
        codec_a.dump_v1(codec_a.load_v2(codec_a.dump_v2(after_v1)))
    )
    report.check(
        "有状态交替链收敛：经过一次 v1 后再走 v2->v1 仍稳定在同一有损状态",
        after_v1 == stable_lossy
        and after_v2_then_v1 == stable_lossy
        and after_v2_then_v1.note is None
        and after_v2_then_v1.submitted_at == obj.submitted_at,
    )

    # ===== 6. 缓存隔离取证 ================================================
    report.section("6. 缓存隔离取证：v1 已缓存，v2 不复用其字段规则")
    cache_report = codec_a.dispatch_cache_report()
    report.check(
        "dispatch 缓存中 V1Tag -> v1 生成函数、V2Tag -> v2 生成函数（各自独立）",
        cache_report["v1_load_is_cached_hook"]
        and cache_report["v2_load_is_cached_hook"]
        and cache_report["v1_dump_is_cached_hook"]
        and cache_report["v2_dump_is_cached_hook"]
        and cache_report["cached_structure_hooks_distinct"],
    )
    v1_load_rules = codec_a.rule_map("v1", "load")
    v2_load_rules = codec_a.rule_map("v2", "load")
    report.check(
        "两版生成函数携带的 override 改名规则不同（v1 历史键 vs v2 局部名）",
        v1_load_rules.get("approval_id") == "approvalId"
        and v1_load_rules.get("note") == "comment"
        and v1_load_rules.get("risk") is None  # omit 规则不产生 rename
        and v2_load_rules.get("approval_id") is None
        and "comment" not in v2_load_rules,
        f"v1={v1_load_rules}; v2={v2_load_rules}",
    )
    v2_after_v1_warm = codec_a.load_v2(v2_archive)
    report.check(
        "v1 缓存热后读取真实 v2 归档仍得到规范映射（行为级隔离证据）",
        v2_after_v1_warm.approvers[0].name == "林岚"
        and v2_after_v1_warm.approvers[1].name == "陈默"
        and v2_after_v1_warm.risk == obj.risk
        and v2_after_v1_warm.note is None
        and v2_after_v1_warm.submitted_at == obj.submitted_at,
    )

    # 跨规则拒绝用例：把另一版的扁平键喂给本版生成 hook，不得静默套用规则。
    v2_flat = codec_a.v2.dump_fn(obj)
    cross_v1_into_v2 = _expect_failure(lambda: codec_a.v2.load_fn(v1_raw, Approval))
    cross_v2_into_v1 = _expect_failure(lambda: codec_a.v1.load_fn(v2_flat, Approval))
    report.check(
        "v1 扁平载荷喂给 v2 生成规则 -> 报错而非套用 v1 改名",
        cross_v1_into_v2 is not None,
        cross_v1_into_v2 or "",
    )
    report.check(
        "v2 扁平载荷喂给 v1 生成规则 -> 报错而非套用 v2 局部名",
        cross_v2_into_v1 is not None,
        cross_v2_into_v1 or "",
    )

    # ===== 7. 调换注册顺序 ================================================
    report.section("7. 调换注册顺序：order=('v2','v1') 的全新 codec 对照")
    codec_b = build_codec(order=("v2", "v1"))
    report.check(
        "顺序 B 记录为 v2 -> v1", codec_b.order == ("v2", "v1"), str(codec_b.order)
    )
    for _ in range(3):  # 先预热 v2
        codec_b.load_v2(codec_b.dump_v2(obj))
    b_v1 = codec_b.dump_v1(obj)
    b_v2 = codec_b.dump_v2(obj)
    report.check("顺序交换后 v1 产物与顺序 A 深度一致", jsonable(b_v1) == v1_json)
    report.check("顺序交换后 v2 产物与顺序 A 深度一致", jsonable(b_v2) == v2_json)
    report.check("顺序 B 的 v2 往返无损", codec_b.load_v2(b_v2) == obj)
    report.check(
        "顺序 B 的 v1 往返保持同一有损边界", codec_b.load_v1(b_v1) == lossy_target
    )
    b_cache = codec_b.dispatch_cache_report()
    report.check(
        "顺序 B 同样缓存两套互不相同的版本 hook",
        b_cache["v1_load_is_cached_hook"]
        and b_cache["v2_load_is_cached_hook"]
        and b_cache["cached_structure_hooks_distinct"],
    )
    report.check(
        "顺序 B 先预热 v2 后读 v1，仍正确应用旧版历史键规则",
        codec_b.load_v1(b_v1).approvers[0].name == "林岚"
        and b_v1["approvers"][0]["displayName"] == "林岚"
        and codec_b.load_v1(b_v1).approval_id == "AP-2026-1130-007",
    )
    report.check(
        "两种注册顺序产出的字段改名规则表一致",
        codec_a.rule_map("v1", "load") == codec_b.rule_map("v1", "load")
        and codec_a.rule_map("v2", "load") == codec_b.rule_map("v2", "load"),
    )

    # ===== 8. 对照组：单一共享缓存规则的串版风险 ==========================
    report.section("8. 对照组：同一类型只注册一套缓存规则时会串版/误读")
    naive = cattrs.Converter(detailed_validation=True)
    naive_hook = make_dict_structure_fn(
        Approver,
        naive,
        person_id=override(rename="uid"),
        name=override(rename="displayName"),
        role=override(rename="approverRole"),
    )
    naive.register_structure_hook(Approver, naive_hook)
    legacy_record = {
        "uid": "u-1",
        "displayName": "旧格式审批人",
        "approverRole": "chair",
    }
    warmed = naive.structure(legacy_record, Approver)
    control_error = _expect_failure(
        lambda: naive.structure(
            {"person_id": "u-2", "name": "新格式审批人", "role": "member"},
            Approver,
        )
    )
    report.check(
        "共享单一规则：v1 缓存预热成功；用同一缓存 hook 读 v2 局部名载荷 -> 失败",
        warmed.name == "旧格式审批人" and control_error is not None,
        f"naive v2 read raised {control_error}",
    )
    report.check(
        "本接入的版本标签+独立生成包避免了该复用（见第 6 节行为证据）",
        codec_a.load_v2(v2_archive).approvers[1].name == "陈默",
    )

    return report


def _expect_failure(fn):
    """执行 fn，返回异常类型名；未抛异常返回 None。"""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - 验收脚本需要记录任意失败
        return f"{type(exc).__name__}: {str(exc)[:160]}"
    return None


def main() -> int:
    report = run_acceptance()
    print(report.render_summary())
    if report.failures:
        print(f"\n验收未通过：{len(report.failures)} 项失败。")
        return 1
    print(
        "\n全部验收检查通过：两版双向转换、缺项/空值语义、准确映射、"
        "注册顺序交换与缓存隔离均已证明。"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
