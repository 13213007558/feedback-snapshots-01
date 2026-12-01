"""版本化双向转换接入：一个转换器环境，两版生成规则并存。

架构
----
:class:`VersionedApprovalCodec` 只持有**一个** ``cattrs.Converter``
（即“同一个转换器环境”），其中同时存在：

* 共享的自定义 hook：``datetime`` ↔ 紧凑 UTC 字符串
  （对应样例里“已注册自定义转换的字段” ``Approval.submitted_at``）；
* 公开 DTO 的默认生成 hook（``Approval`` / ``Approver`` /
  ``RiskAssessment`` 的 attrs 生成式 hook，由 Converter 工厂按需生成并缓存）；
* 归档版 TypedDict 的生成 hook（``ApprovalArchive`` 及各 Segment、
  ``ApproverRecord``，由 ``is_typeddict`` 工厂生成并缓存）；
* 两个版本各自独立的字段规则包：用
  :func:`cattrs.gen.make_dict_unstructure_fn` /
  :func:`cattrs.gen.make_dict_structure_fn` 针对公开 DTO ``Approval``
  （及数组元素 ``Approver``）生成，override 映射互不共享；
* 两个版本标签 :data:`V1LegacyWire` / :data:`V2ArchiveWire`（``NewType``
  标记），把各自的生成 hook 注册到同一个 Converter 的 dispatch 注册表。
  标签是不同的类型键，``MultiStrategyDispatch`` 的 ``lru_cache`` 因此为
  两版分别缓存 hook —— 预热任一版本都不可能命中另一版本的字段规则。

v1（旧单层）路径完全是生成式的：生成的 root hook 直接产出旧键扁平字典
（``approvalId / subject / state / submittedAt / comment`` 与历史审批人
键 ``uid / displayName / approverRole / badgeTitle``），``risk`` 被
``omit``。

v2（分段归档）路径：生成的 root hook 产出规范局部键的扁平字典
（字段规则与 :class:`~approval_versioning.models.ApproverRecord`
TypedDict 的局部名一致），再由声明式段映射
:data:`SEGMENT_LEAVES` 投影成 ``header/people/assessment/decisions``
四段信封；读入时先反投影为扁平字典，再走 v2 生成的 structure hook。
分段投影只是与格式契约对应的结构装配，所有字段级改名/省略/自定义
hook/空值处理仍由 cattrs 生成函数承担。

注册顺序可通过 ``order=("v1", "v2")`` / ``("v2", "v1")`` 调换；
两版标签的精确匹配谓词互不重叠，顺序不影响结果。
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, NewType

import cattrs
from cattrs.gen import make_dict_structure_fn, make_dict_unstructure_fn, override

from .models import (
    ARCHIVE_FORMAT,
    ARCHIVE_VERSION,
    V1,
    V2,
    Approval,
    ApprovalArchive,
    Approver,
)

__all__ = [
    "VersionedApprovalCodec",
    "build_codec",
    "dump_datetime_wire",
    "structure_datetime_wire",
    "SEGMENT_LEAVES",
    "V1LegacyWire",
    "V2ArchiveWire",
]

#: 版本标签：仅作为同一 Converter 内的 dispatch 键，运行时永不实例化。
V1LegacyWire = NewType("V1LegacyWire", Approval)
V2ArchiveWire = NewType("V2ArchiveWire", Approval)

#: v2 分段映射：段名 -> 该段容纳的 Approval 局部字段（也是 v2 扁平规则键）。
SEGMENT_LEAVES: dict[str, tuple[str, ...]] = {
    "header": ("approval_id", "title", "status", "submitted_at"),
    "people": ("approvers",),
    "assessment": ("risk",),
    "decisions": ("note",),
}

DATETIME_WIRE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def dump_datetime_wire(value: datetime) -> str:
    """自定义转换：datetime -> 旧/新两版共用的紧凑 UTC 字符串。"""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime(DATETIME_WIRE_FORMAT)


def structure_datetime_wire(value: str, _cl: Any = datetime) -> datetime:
    """自定义转换：紧凑 UTC 字符串 -> 带时区 datetime。"""
    return datetime.strptime(value, DATETIME_WIRE_FORMAT).replace(tzinfo=timezone.utc)


def _make_approver_bundle(converter: cattrs.Converter, version: str):
    """为数组审批人 ``Approver`` 生成某一版本专属的一对 hook。

    v1 使用历史线键（与 TypedDict 的局部名不同）；v2 保留与
    ``ApproverRecord`` 共用的局部字段名。
    """
    if version == V1:
        dump = make_dict_unstructure_fn(
            Approver,
            converter,
            person_id=override(rename="uid"),
            name=override(rename="displayName"),
            role=override(rename="approverRole"),
            badge=override(rename="badgeTitle"),
        )
        load = make_dict_structure_fn(
            Approver,
            converter,
            person_id=override(rename="uid"),
            name=override(rename="displayName"),
            role=override(rename="approverRole"),
            badge=override(rename="badgeTitle"),
        )
    elif version == V2:
        dump = make_dict_unstructure_fn(Approver, converter)
        load = make_dict_structure_fn(Approver, converter)
    else:  # pragma: no cover - 防御
        raise ValueError(f"unknown version: {version!r}")
    return dump, load


def _as_list_unstruct(approver_dump):
    def _dump_approvers(approvers: list[Approver]) -> list[dict[str, Any]]:
        return [approver_dump(item) for item in approvers]

    return _dump_approvers


def _as_list_struct(approver_load):
    def _load_approvers(value: Any, _target: Any) -> list[Approver]:
        return [approver_load(item, Approver) for item in value]

    return _load_approvers


def segmentize(flat: Mapping[str, Any]) -> dict[str, Any]:
    """把 v2 规范扁平字典投影为分段归档信封（不含格式信封之外的转换）。"""
    archive: dict[str, Any] = {
        "format": ARCHIVE_FORMAT,
        "version": ARCHIVE_VERSION,
    }
    for segment, leaves in SEGMENT_LEAVES.items():
        section = {leaf: flat[leaf] for leaf in leaves if leaf in flat}
        archive[segment] = section
    return archive


def desegmentize(archive: Mapping[str, Any]) -> dict[str, Any]:
    """把 v2 分段归档反投影为 v2 生成 hook 期望的规范扁平字典。"""
    flat: dict[str, Any] = {}
    for segment, leaves in SEGMENT_LEAVES.items():
        section = archive.get(segment) or {}
        for leaf in leaves:
            if leaf in section:
                flat[leaf] = section[leaf]
    return flat


@dataclass
class VersionBundle:
    version: str
    dump_fn: Any
    load_fn: Any
    approver_dump_fn: Any
    approver_load_fn: Any
    tag: Any


class VersionedApprovalCodec:
    """版本化双向转换接入；一个 Converter 承载两版规则与全部线类型。

    :param converter: 可选的共享 Converter；不传则新建一个生成式
        ``cattrs.Converter``。传入同一 converter 可把本接入与其它 hook
        环境合并。
    :param order: 版本包的构建/注册顺序，``("v1", "v2")`` 或
        ``("v2", "v1")``，用于验证注册顺序不影响结果与缓存隔离。
    """

    def __init__(
        self,
        converter: cattrs.Converter | None = None,
        *,
        order: Sequence[str] = (V1, V2),
    ) -> None:
        self.converter = converter or cattrs.Converter(detailed_validation=True)
        self.order: tuple[str, ...] = tuple(order)
        if set(self.order) != {V1, V2} or len(self.order) != 2:
            raise ValueError("order must be a permutation of ('v1', 'v2')")

        # 1) 共享自定义转换：两版的 submitted_at 都在生成期解析到这两个 hook。
        self.converter.register_unstructure_hook(datetime, dump_datetime_wire)
        self.converter.register_structure_hook(datetime, structure_datetime_wire)

        self._bundles: dict[str, VersionBundle] = {}
        self._tags = {V1: V1LegacyWire, V2: V2ArchiveWire}

        # 2) 按指定顺序逐版生成规则包并注册到同一 Converter 的标签键上。
        for version in self.order:
            self._build_and_register(version)

    # -- 构建 -------------------------------------------------------------

    def _build_and_register(self, version: str) -> VersionBundle:
        approver_dump, approver_load = _make_approver_bundle(self.converter, version)

        if version == V1:
            # 旧单层契约：历史键名；risk 整条省略；note 改名为 comment。
            dump_rules = {
                "approval_id": override(rename="approvalId"),
                "title": override(rename="subject"),
                "status": override(rename="state"),
                "submitted_at": override(rename="submittedAt"),
                "note": override(rename="comment"),
                "risk": override(omit=True),
                "approvers": override(
                    unstruct_hook=_as_list_unstruct(approver_dump),
                    struct_hook=_as_list_struct(approver_load),
                ),
            }
            load_rules = {
                "approval_id": override(rename="approvalId"),
                "title": override(rename="subject"),
                "status": override(rename="state"),
                "submitted_at": override(rename="submittedAt"),
                "note": override(rename="comment"),
                # 旧版结构上没有 risk；生成的 structure hook 直接跳过该字段，
                # 缺失键由 attrs 默认值（None）承接。
                "risk": override(omit=True),
                "approvers": override(
                    struct_hook=_as_list_struct(approver_load),
                    unstruct_hook=_as_list_unstruct(approver_dump),
                ),
            }
            dump_fn = make_dict_unstructure_fn(
                Approval,
                self.converter,
                _cattrs_omit_if_default=True,
                **dump_rules,
            )
            load_fn = make_dict_structure_fn(
                Approval,
                self.converter,
                **load_rules,
            )
        else:
            # 新分段契约的扁平层保留与 ApproverRecord 一致的局部字段名；
            # 仅注入版本专属的审批人数组规则。
            dump_rules = {
                "approvers": override(
                    unstruct_hook=_as_list_unstruct(approver_dump),
                    struct_hook=_as_list_struct(approver_load),
                ),
            }
            load_rules = {
                "approvers": override(
                    struct_hook=_as_list_struct(approver_load),
                    unstruct_hook=_as_list_unstruct(approver_dump),
                ),
            }
            dump_fn = make_dict_unstructure_fn(
                Approval,
                self.converter,
                _cattrs_omit_if_default=True,
                **dump_rules,
            )
            load_fn = make_dict_structure_fn(
                Approval,
                self.converter,
                **load_rules,
            )

        tag = self._tags[version]
        # 注册到同一 Converter：标签是独立 dispatch 键，缓存各自独立。
        self.converter.register_unstructure_hook(tag, dump_fn)
        self.converter.register_structure_hook(tag, load_fn)

        bundle = VersionBundle(
            version=version,
            dump_fn=dump_fn,
            load_fn=load_fn,
            approver_dump_fn=approver_dump,
            approver_load_fn=approver_load,
            tag=tag,
        )
        self._bundles[version] = bundle
        return bundle

    # -- 公共接入 API ------------------------------------------------------

    def bundle(self, version: str) -> VersionBundle:
        return self._bundles[version]

    @property
    def v1(self) -> VersionBundle:
        return self._bundles[V1]

    @property
    def v2(self) -> VersionBundle:
        return self._bundles[V2]

    def dump(self, version: str, approval: Approval) -> dict[str, Any]:
        """把公开 DTO 写成指定版本的线格式（v1 扁平 / v2 分段）。"""
        if version == V1:
            return self.dump_v1(approval)
        if version == V2:
            return self.dump_v2(approval)
        raise ValueError(f"unknown version: {version!r}")

    def load(self, version: str, payload: Mapping[str, Any]) -> Approval:
        """把指定版本的线格式读回公开 DTO。"""
        if version == V1:
            return self.load_v1(payload)
        if version == V2:
            return self.load_v2(payload)
        raise ValueError(f"unknown version: {version!r}")

    def dump_v1(self, approval: Approval) -> dict[str, Any]:
        """旧单层 JSON：经 Converter 的 V1 标签 dispatch（命中独立缓存）。"""
        return self.converter.unstructure(approval, unstructure_as=V1LegacyWire)

    def load_v1(self, data: Mapping[str, Any]) -> Approval:
        """旧单层 JSON -> 公开 DTO。"""
        return self.converter.structure(data, V1LegacyWire)

    def dump_v2(self, approval: Approval) -> dict[str, Any]:
        """新分段归档 JSON：v2 生成规则出扁平层，再投影为四段信封。"""
        flat = self.converter.unstructure(approval, unstructure_as=V2ArchiveWire)
        return segmentize(flat)

    def load_v2(self, archive: Mapping[str, Any]) -> Approval:
        """新分段归档 JSON -> 公开 DTO。"""
        flat = desegmentize(archive)
        return self.converter.structure(flat, V2ArchiveWire)

    # -- JSON 字符串边界（服务收发直接可用） ------------------------------

    def dumps(self, version: str, approval: Approval) -> str:
        """公开 DTO -> 指定版本的 JSON 字符串（两版产物均为 JSON 原生类型）。"""
        return json.dumps(self.dump(version, approval), ensure_ascii=False)

    def loads(self, version: str, text: str | bytes | bytearray) -> Approval:
        """指定版本的 JSON 字符串 -> 公开 DTO。"""
        return self.load(version, json.loads(text))

    def validate_archive(self, archive: Mapping[str, Any]) -> ApprovalArchive:
        """用同一 Converter 的 TypedDict 生成 hook 校验/规范化归档图。

        会把 ``header.submitted_at`` 还原为 datetime、
        ``assessment.risk`` 还原为 ``RiskAssessment``、
        ``people.approvers`` 元素还原为 ``ApproverRecord`` dict ——
        证明公开 DTO 与归档 TypedDict 在同一转换器环境里协同。
        """
        return self.converter.structure(archive, ApprovalArchive)

    # -- 缓存与规则 introspection（验收证据） ------------------------------

    def dispatch_cache_report(self) -> dict[str, Any]:
        """返回 Converter dispatch 缓存与两版已缓存 hook 的身份证据。"""
        structure_dispatch = self.converter._structure_func.dispatch
        unstructure_dispatch = self.converter._unstructure_func.dispatch
        return {
            "structure_cache_info": structure_dispatch.cache_info(),
            "unstructure_cache_info": unstructure_dispatch.cache_info(),
            "v1_structure_hook": structure_dispatch(V1LegacyWire),
            "v2_structure_hook": structure_dispatch(V2ArchiveWire),
            "v1_unstructure_hook": unstructure_dispatch(V1LegacyWire),
            "v2_unstructure_hook": unstructure_dispatch(V2ArchiveWire),
            "v1_load_is_cached_hook": structure_dispatch(V1LegacyWire)
            is self.v1.load_fn,
            "v2_load_is_cached_hook": structure_dispatch(V2ArchiveWire)
            is self.v2.load_fn,
            "v1_dump_is_cached_hook": unstructure_dispatch(V1LegacyWire)
            is self.v1.dump_fn,
            "v2_dump_is_cached_hook": unstructure_dispatch(V2ArchiveWire)
            is self.v2.dump_fn,
            "cached_structure_hooks_distinct": (
                structure_dispatch(V1LegacyWire)
                is not structure_dispatch(V2ArchiveWire)
            ),
        }

    def rule_map(self, version: str, direction: str) -> dict[str, str | None]:
        """读取某版生成函数实际携带的字段改名规则（attr -> 线键）。"""
        bundle = self.bundle(version)
        fn = bundle.dump_fn if direction == "dump" else bundle.load_fn
        overrides = getattr(fn, "overrides", {})
        return {
            attr: (ov.rename if ov is not None else None)
            for attr, ov in overrides.items()
        }


def build_codec(
    order: Sequence[str] = (V1, V2),
    converter: cattrs.Converter | None = None,
) -> VersionedApprovalCodec:
    """工厂：按给定注册顺序构建版本化 codec。"""
    return VersionedApprovalCodec(converter, order=order)
