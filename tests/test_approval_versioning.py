"""审批数据两版格式（旧单层 JSON / 新分段归档）版本化转换的验收测试。

运行（仓库根目录）：
    .venv/bin/python -m pytest -q -o addopts= tests/test_approval_versioning.py

完整的带报告场景另见 ``approval_versioning/verify.py`` 与根目录
``verify_approval_versions.py``。
"""

from __future__ import annotations

import copy
import json
import sys
from datetime import datetime
from pathlib import Path

import attrs
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # 允许直接从 tests/ 目录或任意 cwd 运行
    sys.path.insert(0, str(ROOT))

import cattrs  # noqa: E402
from cattrs.errors import ClassValidationError  # noqa: E402
from cattrs.gen import make_dict_structure_fn, override  # noqa: E402

from approval_versioning import (  # noqa: E402
    UNSET,
    Approval,
    ApprovalArchive,
    Approver,
    ApproverRecord,
    RiskAssessment,
    build_codec,
    sample_approval,
)
from approval_versioning.verify import jsonable, run_acceptance  # noqa: E402

ORDERS = [("v1", "v2"), ("v2", "v1")]


@pytest.fixture(params=ORDERS, ids=["order-v1-first", "order-v2-first"])
def codec(request):
    return build_codec(order=request.param)


def test_full_acceptance_report_has_no_failures():
    """运行 verify.run_acceptance 的全部 50+ 项断言。"""
    report = run_acceptance()
    assert not report.failures, report.render_summary()


def test_sample_carries_the_three_required_ingredients():
    obj = sample_approval()
    assert isinstance(obj.risk, RiskAssessment) and obj.risk.level == "high"
    assert obj.note is None  # 显式空值
    assert isinstance(obj.submitted_at, datetime)
    assert obj.submitted_at.utcoffset() is not None  # 自定义转换字段


def test_v1_writes_exact_legacy_keys(codec):
    obj = sample_approval()
    v1 = codec.dump_v1(obj)
    assert set(v1) == {
        "approvalId",
        "subject",
        "state",
        "approvers",
        "submittedAt",
        "comment",
    }
    # 旧版省略的嵌套字段
    assert "risk" not in v1 and "assessment" not in v1
    # 显式空值以键存在的 null 写出
    assert "comment" in v1 and v1["comment"] is None
    # 注册的自定义 datetime 转换
    assert v1["submittedAt"] == "2026-11-30T09:05:30Z"
    # 数组审批人的历史局部键
    assert [set(a) for a in v1["approvers"]] == [
        {"uid", "displayName", "approverRole", "badgeTitle"},
        {"uid", "displayName", "approverRole", "badgeTitle"},
    ]
    assert v1["approvers"][0]["displayName"] == "林岚"
    assert v1["approvers"][1]["badgeTitle"] is None
    json.dumps(v1, ensure_ascii=False)  # 纯 JSON 可序列化


def test_v1_readback_missing_semantics_and_single_loss(codec):
    obj = sample_approval()
    back = codec.load_v1(codec.dump_v1(obj))
    # 唯一信息损失：旧版省略的 risk 回落默认 None
    assert back == attrs.evolve(obj, risk=None)
    assert back.risk is None
    assert back.note is None  # 显式 null -> None
    assert back.submitted_at == obj.submitted_at
    assert back.approvers == obj.approvers

    # 缺少 comment 键 -> UNSET 哨兵，区别于显式 null
    v1 = codec.dump_v1(obj)
    missing_comment = {k: v for k, v in v1.items() if k != "comment"}
    assert codec.load_v1(missing_comment).note is UNSET

    # v1 规则忽略不属于旧契约的 risk 键
    ghost = copy.deepcopy(v1)
    ghost["risk"] = {"level": "low", "score": 1, "factors": []}
    assert codec.load_v1(ghost).risk is None


def test_v2_segmented_archive_exact_mapping(codec):
    obj = sample_approval()
    archive = codec.dump_v2(obj)
    wire = jsonable(archive)
    assert archive["format"] == "approval-archive"
    assert archive["version"] == 2
    assert wire["header"] == {
        "approval_id": "AP-2026-1130-007",
        "title": "年度预算外采购审批",
        "status": "approved",
        "submitted_at": "2026-11-30T09:05:30Z",
    }
    assert wire["people"]["approvers"] == [
        {"person_id": "u-1001", "name": "林岚", "role": "chair", "badge": "合规主审"},
        {"person_id": "u-1002", "name": "陈默", "role": "member", "badge": None},
    ]
    assert wire["assessment"]["risk"] == {
        "level": "high",
        "score": 82,
        "factors": ["金额超阈值", "跨部门会签"],
    }
    assert archive["decisions"] == {"note": None}


def test_v2_roundtrip_is_lossless_and_handles_missing(codec):
    obj = sample_approval()
    archive = codec.dump_v2(obj)
    assert codec.load_v2(archive) == obj

    missing_note = jsonable(archive)
    del missing_note["decisions"]["note"]
    assert codec.load_v2(missing_note).note is UNSET

    missing_risk = jsonable(archive)
    del missing_risk["assessment"]["risk"]
    assert codec.load_v2(missing_risk).risk is None


def test_archive_typeddict_and_public_dto_coexist_in_one_converter(codec):
    archive = codec.dump_v2(sample_approval())
    validated = codec.validate_archive(archive)
    assert isinstance(validated, dict)
    assert isinstance(validated["header"]["submitted_at"], datetime)
    assert validated["header"]["submitted_at"] == sample_approval().submitted_at
    assert isinstance(validated["assessment"]["risk"], RiskAssessment)

    record = archive["people"]["approvers"][0]
    as_td = codec.converter.structure(record, ApproverRecord)
    as_dto = codec.converter.structure(record, Approver)
    assert isinstance(as_td, dict) and isinstance(as_dto, Approver)
    assert as_td["name"] == as_dto.name == "林岚"
    assert codec.converter.get_structure_hook(
        ApproverRecord
    ) is not codec.converter.get_structure_hook(Approver)
    # 归档根类型本身也在同一转换器里有生成 hook
    assert codec.converter.get_structure_hook(ApprovalArchive) is not None


def test_alternating_roundtrips_keep_version_semantics(codec):
    obj = sample_approval()
    stable_lossy = attrs.evolve(obj, risk=None)
    for round_index in range(4):
        if round_index % 2 == 0:
            assert codec.load_v2(codec.dump_v2(obj)) == obj
        else:
            assert codec.load_v1(codec.dump_v1(obj)) == stable_lossy


def test_cache_warmed_v1_does_not_leak_into_v2(codec):
    obj = sample_approval()
    # 先把 v1 缓存打热
    for _ in range(3):
        codec.load_v1(codec.dump_v1(obj))
    dispatch = codec.converter._structure_func.dispatch
    assert dispatch(codec.v1.tag) is codec.v1.load_fn
    assert dispatch(codec.v2.tag) is codec.v2.load_fn
    assert codec.v1.load_fn is not codec.v2.load_fn

    # 热缓存之后读 v2 仍按 v2 局部名规则精确映射
    back_v2 = codec.load_v2(codec.dump_v2(obj))
    assert back_v2 == obj
    assert back_v2.approvers[0].name == "林岚"

    # 跨规则喂错版本的扁平键必须报错，而不是静默套用对方改名
    v1_raw = codec.dump_v1(obj)
    v2_flat = codec.v2.dump_fn(obj)
    with pytest.raises(ClassValidationError):
        codec.v2.load_fn(v1_raw, Approval)
    with pytest.raises(ClassValidationError):
        codec.v1.load_fn(v2_flat, Approval)


def test_registration_order_swap_produces_identical_artifacts():
    obj = sample_approval()
    first = build_codec(order=("v1", "v2"))
    second = build_codec(order=("v2", "v1"))
    assert jsonable(first.dump_v1(obj)) == jsonable(second.dump_v1(obj))
    assert jsonable(first.dump_v2(obj)) == jsonable(second.dump_v2(obj))
    assert (
        first.load_v2(first.dump_v2(obj)) == second.load_v2(second.dump_v2(obj)) == obj
    )
    lossy = attrs.evolve(obj, risk=None)
    assert first.load_v1(first.dump_v1(obj)) == lossy
    assert second.load_v1(second.dump_v1(obj)) == lossy
    assert first.rule_map("v1", "load") == second.rule_map("v1", "load")
    assert first.rule_map("v2", "load") == second.rule_map("v2", "load")


def test_naive_single_shared_cached_rule_cross_read_fails():
    """对照组：同一类型只缓存一套 v1 规则时，读 v2 局部名载荷会失败。"""
    naive = cattrs.Converter(detailed_validation=True)
    shared_hook = make_dict_structure_fn(
        Approver,
        naive,
        person_id=override(rename="uid"),
        name=override(rename="displayName"),
        role=override(rename="approverRole"),
    )
    naive.register_structure_hook(Approver, shared_hook)
    warmed = naive.structure(
        {"uid": "u-1", "displayName": "旧", "approverRole": "chair"}, Approver
    )
    assert warmed.name == "旧"
    with pytest.raises(ClassValidationError):
        naive.structure({"person_id": "u-2", "name": "新", "role": "member"}, Approver)


def test_custom_datetime_hook_is_shared_by_both_versions():
    codec = build_codec()
    obj = sample_approval()
    assert codec.dump_v1(obj)["submittedAt"] == "2026-11-30T09:05:30Z"
    assert codec.dump_v2(obj)["header"]["submitted_at"] == "2026-11-30T09:05:30Z"
    assert codec.load_v1(codec.dump_v1(obj)).submitted_at == obj.submitted_at
    assert codec.load_v2(codec.dump_v2(obj)).submitted_at == obj.submitted_at
