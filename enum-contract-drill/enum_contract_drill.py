"""
enum_contract_drill.py
=======================

drf-spectacular 枚举契约的“两版响应 + 注册顺序交换 + 契约变更归因”核验编排。

本模块不修改 drf-spectacular 任何源码，全部通过公开 API 驱动**真实的**
``drf_spectacular.generators.SchemaGenerator``（含默认 ``postprocess_schema_enums``
后处理钩子）生成 OpenAPI 文档，然后把 ``$ref`` 展开到组件级，核对：

1. 两个共享同一显示值集合、但语义/弃用策略不同的枚举，必须保持为两个独立组件，
   不能被“按值哈希强合并”；
2. 一个复用同一含义的公开枚举被两个字段引用时，必须去重为同一个组件，
   组件名由语义身份固定，与端点注册/扫描顺序无关；
3. 字段的 ``deprecated`` 与弃用/兼容范围说明停留在**字段引用处**
   （``allOf: [$ref]`` 的同级关键字），枚举组件本身只承载取值；
4. v1 -> v2 增加新值时，用组件/字段/操作三层差异指出“谁真正改变了契约”；
5. 内部枚举的变更只影响内部端点；合作方公开端点投影的指纹保持不变。

运行：``.venv/bin/python enum-contract-drill/enum_contract_drill.py run``
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import io
import json
import re
import sys
import types
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DRILL_DIR = Path(__file__).resolve().parent
REPO_ROOT = DRILL_DIR.parent


def _bootstrap_django() -> None:
    """独立运行时配置最小 Django 环境；在仓库 pytest/conftest 下则复用已配置环境。"""
    from django.conf import settings as dj_settings

    if not dj_settings.configured:
        dj_settings.configure(
            SECRET_KEY="enum-contract-drill-local-only",
            DEBUG=False,
            ALLOWED_HOSTS=["*"],
            INSTALLED_APPS=[
                "django.contrib.auth",
                "django.contrib.contenttypes",
                "rest_framework",
                "drf_spectacular",
            ],
            REST_FRAMEWORK={"DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema"},
            SPECTACULAR_SETTINGS={
                "TITLE": "Enum Contract Orchestration (FB-20261205-WORK-57234)",
                "VERSION": "1.0.0",
                # 关键：关闭操作按路径字母排序，让 urlpatterns 注册顺序真正决定扫描顺序，
                # 从而严格检验“组件名独立于扫描路径先后”。
                "SORT_OPERATIONS": False,
                "ENUM_GENERATE_CHOICE_DESCRIPTION": True,
                "ENUM_ADD_EXPLICIT_BLANK_NULL_CHOICE": True,
            },
        )
    import django

    django.setup()


_bootstrap_django()

import yaml  # noqa: E402
from django.db.models import TextChoices  # noqa: E402
from django.urls import path  # noqa: E402
from rest_framework import serializers  # noqa: E402
from rest_framework.views import APIView  # noqa: E402

import drf_spectacular  # noqa: E402
from drf_spectacular.drainage import GENERATOR_STATS  # noqa: E402
from drf_spectacular.generators import SchemaGenerator  # noqa: E402
from drf_spectacular.plumbing import (  # noqa: E402
    _load_enum_name_overrides,
    build_choice_description_list,
)
from drf_spectacular.settings import patched_settings  # noqa: E402
from drf_spectacular.utils import (  # noqa: E402
    extend_schema,
    extend_schema_field,
    extend_schema_serializer,
)

# ---------------------------------------------------------------------------
# 领域剧本：三个语义身份
# ---------------------------------------------------------------------------

CANONICAL_COMPONENTS = {
    "channel": "DeliveryChannelEnum",
    "public_mode": "FulfillmentModeEnum",
    "legacy_mode": "LegacyFulfillmentModeEnum",
}

# v1 基线：两个业务枚举共享完全相同的 (value, label) 显示值集合。
BASE_CHANNEL_CHOICES: List[Tuple[str, str]] = [
    ("email", "Email"),
    ("sms", "SMS"),
    ("push", "Push"),
]
BASE_MODE_CHOICES: List[Tuple[str, str]] = [
    ("standard", "Standard"),
    ("express", "Express"),
    ("overnight", "Overnight"),
]
# 下一版本（v2-public）：对外履约枚举增加新值 —— 合作方契约真正变化。
PUBLIC_MODE_V2_ADD: Tuple[str, str] = ("drone", "Drone delivery")
# 受控变异（v2-internal）：内部遗留枚举增加新值 —— 不应波及合作方客户端。
INTERNAL_LEGACY_V2_ADD: Tuple[str, str] = ("warehouse", "Warehouse routing")

PROFILE_CHOICES: Dict[str, Dict[str, List[Tuple[str, str]]]] = {
    "v1": {
        "channel": BASE_CHANNEL_CHOICES,
        "public_mode": BASE_MODE_CHOICES,
        "legacy_mode": BASE_MODE_CHOICES,
    },
    "v2-public": {
        "channel": BASE_CHANNEL_CHOICES,
        "public_mode": BASE_MODE_CHOICES + [PUBLIC_MODE_V2_ADD],
        "legacy_mode": BASE_MODE_CHOICES,
    },
    "v2-internal": {
        "channel": BASE_CHANNEL_CHOICES,
        "public_mode": BASE_MODE_CHOICES,
        "legacy_mode": BASE_MODE_CHOICES + [INTERNAL_LEGACY_V2_ADD],
    },
}

PARTNER_PATHS = [
    "/orders/",
    "/notifications/",
    "/customers/preferences/",
]
INTERNAL_PATHS = ["/legacy-orders/"]
ALL_PATHS = PARTNER_PATHS + INTERNAL_PATHS

NOTE_PUBLIC_MODE = (
    "当前对外履约方式（合作方公开契约）：订单实际采用的履约路由语义。"
    "取值集合随版本演进，新增枚举值会改变合作方生成客户端的枚举类型。"
)
NOTE_LEGACY_MODE = (
    "【已弃用】旧内部履约路由策略；与 FulfillmentModeEnum 仅共享显示值集合，"
    "字段语义与弃用策略完全不同。兼容范围：v1-v2 取值冻结、不再新增，计划 v3 移除；"
    "历史订单读取仍可能返回 standard/express/overnight。迁移目标：Order.mode / FulfillmentModeEnum。"
)
NOTE_CHANNEL = (
    "公开投递渠道，全平台同一含义；与 CustomerPreference.preferred_channel "
    "复用同一个公开枚举 DeliveryChannelEnum。"
)
NOTE_PREFERRED_CHANNEL = (
    "客户偏好投递渠道；语义与 Notification.channel 完全相同，"
    "复用公开枚举 DeliveryChannelEnum。"
)


# 三个语义身份对应的真实 TextChoices 枚举。两版响应在同一进程内编排，
# 因此 v1/v2 的演进用各自的枚举类模拟“两个版本的代码”，但规范组件名保持不变。
class DeliveryChannel(TextChoices):
    """公开枚举：通知渠道与客户偏好复用同一含义（跨两端点、两字段）。"""

    EMAIL = "email", "Email"
    SMS = "sms", "SMS"
    PUSH = "push", "Push"


class FulfillmentModeV1(TextChoices):
    """对外履约方式（v1 当前契约）。"""

    STANDARD = "standard", "Standard"
    EXPRESS = "express", "Express"
    OVERNIGHT = "overnight", "Overnight"


class FulfillmentModeV2Public(TextChoices):
    """对外履约方式（v2 下一版本）：新增 drone —— 合作方契约变更点。"""

    STANDARD = "standard", "Standard"
    EXPRESS = "express", "Express"
    OVERNIGHT = "overnight", "Overnight"
    DRONE = "drone", "Drone delivery"


class LegacyFulfillmentModeV1(TextChoices):
    """内部遗留履约路由（v1）：与 FulfillmentModeV1 共享显示值集合，语义/弃用不同。"""

    STANDARD = "standard", "Standard"
    EXPRESS = "express", "Express"
    OVERNIGHT = "overnight", "Overnight"


class LegacyFulfillmentModeV2Internal(TextChoices):
    """内部遗留履约路由（受控变异版本）：新增 warehouse，仅影响内部端点。"""

    STANDARD = "standard", "Standard"
    EXPRESS = "express", "Express"
    OVERNIGHT = "overnight", "Overnight"
    WAREHOUSE = "warehouse", "Warehouse routing"


PROFILE_ENUM_CLASSES: Dict[str, Dict[str, type]] = {
    "v1": {
        "channel": DeliveryChannel,
        "public_mode": FulfillmentModeV1,
        "legacy_mode": LegacyFulfillmentModeV1,
    },
    "v2-public": {
        "channel": DeliveryChannel,
        "public_mode": FulfillmentModeV2Public,
        "legacy_mode": LegacyFulfillmentModeV1,
    },
    "v2-internal": {
        "channel": DeliveryChannel,
        "public_mode": FulfillmentModeV1,
        "legacy_mode": LegacyFulfillmentModeV2Internal,
    },
}


def make_contract_enum_field_class(enum_cls, component_name: str):
    """
    构造一个带 ``@extend_schema_field(..., component_name=...)`` 的 ChoiceField 子类。

    组件名直接绑定到**枚举的语义身份**：即使两个枚举的取值哈希完全相同，
    也会注册为各自独立、名称稳定的组件；枚举值随版本变化时组件名不变。
    """
    choices = list(enum_cls.choices)
    enum_schema = {
        "type": "string",
        "enum": [value for value, _label in choices],
        "description": build_choice_description_list(choices),
    }

    class ContractEnumField(serializers.ChoiceField):
        def __init__(self, **kwargs: Any) -> None:
            kwargs.setdefault("choices", choices)
            super().__init__(**kwargs)

    return extend_schema_field(enum_schema, component_name=component_name)(ContractEnumField)


# 端点规格：path -> (view 名, serializer 名, 表面分组, 枚举字段键)
ENDPOINT_SPEC: List[Dict[str, str]] = [
    {"path": "/orders/", "view": "OrderView", "serializer": "Order",
     "surface": "partner", "field_key": "Order.mode"},
    {"path": "/legacy-orders/", "view": "LegacyOrderView", "serializer": "LegacyOrder",
     "surface": "internal", "field_key": "LegacyOrder.legacy_mode"},
    {"path": "/notifications/", "view": "NotificationView", "serializer": "Notification",
     "surface": "partner", "field_key": "Notification.channel"},
    {"path": "/customers/preferences/", "view": "PreferenceView", "serializer": "Preference",
     "surface": "partner", "field_key": "Preference.preferred_channel"},
]


class Scenario:
    """一次可重复的 schema 生成运行的全部输入与结果。"""

    def __init__(self, run_key: str, profile_id: str, strategy: str, order: str):
        self.run_key = run_key
        self.profile_id = profile_id
        self.strategy = strategy
        self.order = order
        self.choices = PROFILE_CHOICES[profile_id]
        self.enums: Dict[str, Any] = {}
        self.urlconf_name = f"enum_contract_urls_{run_key}_{uuid.uuid4().hex[:8]}"
        self.schema: Optional[Dict[str, Any]] = None
        self.warnings: Dict[str, int] = {}
        self.errors: Dict[str, int] = {}
        self.stderr_text = ""
        self.urlpatterns: List[Any] = []
        self.classes: Dict[str, Any] = {}

    def build(self) -> "Scenario":
        self.enums = dict(PROFILE_ENUM_CLASSES[self.profile_id])
        channel_enum = self.enums["channel"]
        public_enum = self.enums["public_mode"]
        legacy_enum = self.enums["legacy_mode"]

        hardened = self.strategy == "hardened"
        if hardened:
            public_field_cls = make_contract_enum_field_class(
                public_enum, CANONICAL_COMPONENTS["public_mode"]
            )
            legacy_field_cls = make_contract_enum_field_class(
                legacy_enum, CANONICAL_COMPONENTS["legacy_mode"]
            )

        class OrderSerializer(serializers.Serializer):
            order_id = serializers.IntegerField()
            if hardened:
                mode = public_field_cls(help_text=NOTE_PUBLIC_MODE)
            else:
                mode = serializers.ChoiceField(
                    choices=public_enum.choices, help_text=NOTE_PUBLIC_MODE
                )

        @extend_schema_serializer(deprecate_fields=["legacy_mode"])
        class LegacyOrderSerializer(serializers.Serializer):
            legacy_id = serializers.IntegerField()
            if hardened:
                legacy_mode = legacy_field_cls(help_text=NOTE_LEGACY_MODE)
            else:
                legacy_mode = serializers.ChoiceField(
                    choices=legacy_enum.choices, help_text=NOTE_LEGACY_MODE
                )

        class NotificationSerializer(serializers.Serializer):
            note_id = serializers.IntegerField()
            channel = serializers.ChoiceField(
                choices=channel_enum.choices, help_text=NOTE_CHANNEL
            )

        class PreferenceSerializer(serializers.Serializer):
            pref_id = serializers.IntegerField()
            preferred_channel = serializers.ChoiceField(
                choices=channel_enum.choices, help_text=NOTE_PREFERRED_CHANNEL
            )

        serializers_by_name = {
            "Order": OrderSerializer,
            "LegacyOrder": LegacyOrderSerializer,
            "Notification": NotificationSerializer,
            "Preference": PreferenceSerializer,
        }
        self.classes["serializers"] = serializers_by_name

        views: Dict[str, type] = {}
        for spec in ENDPOINT_SPEC:
            serializer_cls = serializers_by_name[spec["serializer"]]

            class _View(APIView):
                @extend_schema(responses=serializer_cls)
                def get(self, request: Any) -> None:  # pragma: no cover - 仅用于 schema 生成
                    return None

            _View.__name__ = spec["view"]
            _View.__qualname__ = f"enum_contract_drill.{spec['view']}"
            views[spec["view"]] = _View
        self.classes["views"] = views

        patterns_a: List[Any] = []
        for spec in ENDPOINT_SPEC:
            route = spec["path"].strip("/") + "/"
            patterns_a.append(path(route, views[spec["view"]].as_view()))
        patterns = patterns_a if self.order == "A" else list(reversed(patterns_a))
        self.urlpatterns = patterns

        urlconf = types.ModuleType(self.urlconf_name)
        urlconf.urlpatterns = patterns
        sys.modules[self.urlconf_name] = urlconf
        return self


def generate_schema(scenario: Scenario) -> Scenario:
    """用真实 SchemaGenerator + 默认后处理钩子生成一版 OpenAPI 文档。"""
    scenario.build()

    patches: Dict[str, Any] = {"SORT_OPERATIONS": False}
    if scenario.strategy == "hardened":
        # 确实等价的公开枚举：同一取值哈希 -> 固定规范组件名，交由枚举后处理去重。
        patches["ENUM_NAME_OVERRIDES"] = {
            CANONICAL_COMPONENTS["channel"]: list(scenario.enums["channel"].choices),
        }
    elif scenario.strategy == "native-override-collision":
        # 对照实验：试图用 ENUM_NAME_OVERRIDES 同时命名两个同值异义枚举。
        patches["ENUM_NAME_OVERRIDES"] = {
            CANONICAL_COMPONENTS["channel"]: list(scenario.enums["channel"].choices),
            CANONICAL_COMPONENTS["public_mode"]: list(scenario.enums["public_mode"].choices),
            CANONICAL_COMPONENTS["legacy_mode"]: list(scenario.enums["legacy_mode"].choices),
        }

    stderr_buffer = io.StringIO()
    with patched_settings(patches), contextlib.redirect_stderr(stderr_buffer):
        _load_enum_name_overrides.cache_clear()
        GENERATOR_STATS.reset()
        generator = SchemaGenerator(urlconf=scenario.urlconf_name)
        scenario.schema = generator.get_schema(public=True)
        scenario.warnings = dict(GENERATOR_STATS._warn_cache)
        scenario.errors = dict(GENERATOR_STATS._error_cache)
    scenario.stderr_text = stderr_buffer.getvalue()
    return scenario

# ---------------------------------------------------------------------------
# Schema 检视：$ref 展开、字段清册、客户端表面投影、契约差异归因
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def resolve_ref_node(node: Any) -> Optional[Tuple[str, Dict[str, Any]]]:
    """
    把字段属性节点归一化为 (组件名, 字段级同级关键字)。

    drf-spectacular 的 safe_ref 会在 $ref 带有 description/deprecated 等兄弟
    关键字时包装成 ``allOf: [{$ref}]``，这正是“弃用说明跟随实际引用”的载体。
    """
    if not isinstance(node, dict):
        return None
    if "$ref" in node and isinstance(node["$ref"], str):
        name = node["$ref"].split("/")[-1]
        siblings = {k: v for k, v in node.items() if k != "$ref"}
        return name, siblings
    all_of = node.get("allOf")
    if (
        isinstance(all_of, list)
        and len(all_of) == 1
        and isinstance(all_of[0], dict)
        and isinstance(all_of[0].get("$ref"), str)
    ):
        name = all_of[0]["$ref"].split("/")[-1]
        siblings = {k: v for k, v in node.items() if k != "allOf"}
        return name, siblings
    return None


def all_refs(obj: Any) -> set:
    refs: set = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "$ref" and isinstance(value, str):
                refs.add(value)
            else:
                refs |= all_refs(value)
    elif isinstance(obj, list):
        for item in obj:
            refs |= all_refs(item)
    return refs


def build_inventory(schema: Dict[str, Any]) -> Dict[str, Any]:
    """展开全部序列化器字段到枚举组件，得到每个字段的真实取值与弃用说明。"""
    components = schema.get("components", {}).get("schemas", {})
    enum_components = {
        name: comp for name, comp in components.items()
        if isinstance(comp, dict) and "enum" in comp
    }

    fields: Dict[str, Dict[str, Any]] = {}
    ref_to_fields: Dict[str, List[str]] = {}

    for component_name, component in components.items():
        if not isinstance(component, dict) or not isinstance(component.get("properties"), dict):
            continue
        for field_name, prop in component["properties"].items():
            node = prop
            is_array = False
            if isinstance(prop, dict) and prop.get("type") == "array" and isinstance(prop.get("items"), dict):
                node = prop["items"]
                is_array = True

            entry: Dict[str, Any] = {
                "field_key": f"{component_name}.{field_name}",
                "serializer": component_name,
                "field": field_name,
                "array": is_array,
                "ref_component": None,
                "values": None,
                "field_deprecated": False,
                "field_description": "",
                "component_deprecated": None,
                "component_description": "",
            }
            resolved = resolve_ref_node(node) if isinstance(node, dict) else None
            if resolved is not None:
                ref_name, siblings = resolved
                entry["ref_component"] = ref_name
                entry["field_deprecated"] = bool(siblings.get("deprecated", prop.get("deprecated", False)))
                entry["field_description"] = str(
                    siblings.get("description", prop.get("description", "")) or ""
                )
                target = components.get(ref_name)
                if isinstance(target, dict) and "enum" in target:
                    entry["values"] = list(target["enum"])
                    entry["component_deprecated"] = bool(target.get("deprecated", False))
                    entry["component_description"] = str(target.get("description", "") or "")
                ref_to_fields.setdefault(ref_name, []).append(entry["field_key"])
            elif isinstance(prop, dict):
                entry["field_deprecated"] = bool(prop.get("deprecated", False))
                entry["field_description"] = str(prop.get("description", "") or "")
            fields[entry["field_key"]] = entry

    return {
        "components": components,
        "enum_components": {name: list(comp["enum"]) for name, comp in enum_components.items()},
        "enum_component_schemas": enum_components,
        "fields": fields,
        "ref_to_fields": ref_to_fields,
    }


def reachable_component_names(schema: Dict[str, Any], path_names: List[str]) -> set:
    components = schema.get("components", {}).get("schemas", {})
    stack: List[str] = []
    for path_name in path_names:
        for operation in schema.get("paths", {}).get(path_name, {}).values():
            stack.extend(all_refs(operation))
    seen: set = set()
    while stack:
        ref = stack.pop()
        name = ref.split("/")[-1]
        if name in seen:
            continue
        seen.add(name)
        component = components.get(name)
        if isinstance(component, dict):
            stack.extend(all_refs(component))
    return seen


def surface_fingerprint(schema: Dict[str, Any], path_names: List[str]) -> str:
    """合作方/内部客户端表面 = 选定路径操作 + 沿 $ref 闭包可达的全部组件。"""
    components = schema.get("components", {}).get("schemas", {})
    reachable = reachable_component_names(schema, path_names)
    surface = {
        "paths": {p: schema.get("paths", {}).get(p) for p in path_names},
        "components": {name: components.get(name) for name in sorted(reachable)},
    }
    return canonical_json(surface)


def serializer_to_operations(schema: Dict[str, Any]) -> Dict[str, List[str]]:
    """序列化器组件名 -> 引用它的 ``METHOD path`` 操作清单。"""
    mapping: Dict[str, List[str]] = {}
    for path_name, path_item in schema.get("paths", {}).items():
        for method, operation in path_item.items():
            if not isinstance(operation, dict):
                continue
            for ref in all_refs(operation):
                name = ref.split("/")[-1]
                mapping.setdefault(name, []).append(f"{method.upper()} {path_name}")
    return {name: sorted(set(ops)) for name, ops in mapping.items()}


def diff_contract(old: Scenario, new: Scenario) -> Dict[str, Any]:
    """对比两版 schema 的枚举组件取值、字段展开结果与原始操作。"""
    old_inv = build_inventory(old.schema)
    new_inv = build_inventory(new.schema)
    old_comps = old.schema["components"]["schemas"]
    new_comps = new.schema["components"]["schemas"]

    component_changes: List[Dict[str, Any]] = []
    for name in sorted(set(old_comps) | set(new_comps)):
        old_comp = old_comps.get(name) or {}
        new_comp = new_comps.get(name) or {}
        old_enum = old_comp.get("enum") if isinstance(old_comp, dict) else None
        new_enum = new_comp.get("enum") if isinstance(new_comp, dict) else None
        if old_enum != new_enum or old_comp.get("description") != new_comp.get("description"):
            added = [v for v in (new_enum or []) if v not in (old_enum or [])]
            removed = [v for v in (old_enum or []) if v not in (new_enum or [])]
            component_changes.append({
                "component": name,
                "kind": "enum" if (old_enum is not None or new_enum is not None) else "schema",
                "old_values": old_enum,
                "new_values": new_enum,
                "values_added": added,
                "values_removed": removed,
                "description_changed": old_comp.get("description") != new_comp.get("description"),
            })

    field_changes: List[Dict[str, Any]] = []
    for key in sorted(set(old_inv["fields"]) | set(new_inv["fields"])):
        old_f = old_inv["fields"].get(key)
        new_f = new_inv["fields"].get(key)
        comparable = ("values", "field_deprecated", "field_description", "ref_component")
        if old_f is None or new_f is None or any(
            old_f.get(k) != new_f.get(k) for k in comparable
        ):
            field_changes.append({
                "field_key": key,
                "old_ref": (old_f or {}).get("ref_component"),
                "new_ref": (new_f or {}).get("ref_component"),
                "old_values": (old_f or {}).get("values"),
                "new_values": (new_f or {}).get("values"),
                "old_deprecated": (old_f or {}).get("field_deprecated"),
                "new_deprecated": (new_f or {}).get("field_deprecated"),
            })

    operation_changes: List[str] = []
    for path_name in sorted(set(old.schema.get("paths", {})) | set(new.schema.get("paths", {}))):
        old_item = old.schema.get("paths", {}).get(path_name, {})
        new_item = new.schema.get("paths", {}).get(path_name, {})
        for method in sorted(set(old_item) | set(new_item)):
            if canonical_json(old_item.get(method)) != canonical_json(new_item.get(method)):
                operation_changes.append(f"{method.upper()} {path_name}")

    return {
        "component_changes": component_changes,
        "field_changes": field_changes,
        "operation_changes_raw_refs": operation_changes,
        "old_inventory": old_inv,
        "new_inventory": new_inv,
    }


def attribute_changes(diff: Dict[str, Any], new_scenario: Scenario) -> List[Dict[str, Any]]:
    """把组件级变化归因到字段、端点和客户端表面。"""
    inv = build_inventory(new_scenario.schema)
    ser_to_ops = serializer_to_operations(new_scenario.schema)
    path_surface = {p: ("partner" if p in PARTNER_PATHS else "internal") for p in ALL_PATHS}

    attributions: List[Dict[str, Any]] = []
    for change in diff["component_changes"]:
        comp_name = change["component"]
        field_keys = inv["ref_to_fields"].get(comp_name, [])
        serializer_names = sorted({key.split(".", 1)[0] for key in field_keys})
        operations: List[str] = []
        surfaces = set()
        for serializer_name in serializer_names:
            for op in ser_to_ops.get(serializer_name, []):
                operations.append(op)
                path_part = op.split(" ", 1)[1]
                surfaces.add(path_surface.get(path_part, "unknown"))
        attributions.append({
            "component": comp_name,
            "values_added": change["values_added"],
            "values_removed": change["values_removed"],
            "referencing_fields": field_keys,
            "serializers": serializer_names,
            "operations": sorted(set(operations)),
            "client_surfaces": sorted(surfaces),
        })
    return attributions

# ---------------------------------------------------------------------------
# 断言收集与完整编排
# ---------------------------------------------------------------------------

class CheckBook:
    def __init__(self) -> None:
        self.checks: List[Dict[str, Any]] = []

    def expect(self, check_id: str, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({
            "id": check_id,
            "name": name,
            "ok": bool(ok),
            "detail": detail,
        })

    @property
    def passed_count(self) -> int:
        return sum(1 for c in self.checks if c["ok"])

    @property
    def failed(self) -> List[Dict[str, Any]]:
        return [c for c in self.checks if not c["ok"]]


RUN_PLAN: List[Tuple[str, str, str, str]] = [
    # run_key, profile, strategy, order
    ("h-v1-a", "v1", "hardened", "A"),
    ("h-v1-b", "v1", "hardened", "B"),
    ("h-v2public-a", "v2-public", "hardened", "A"),
    ("h-v2public-b", "v2-public", "hardened", "B"),
    ("h-v2internal-a", "v2-internal", "hardened", "A"),
    ("h-v2internal-b", "v2-internal", "hardened", "B"),
    ("n-v1-a", "v1", "native", "A"),
    ("n-v1-b", "v1", "native", "B"),
    ("n-collision", "v1", "native-override-collision", "A"),
]

RECOMMENDED_PATTERN_SNIPPET = '''# 1) 确实等价、跨字段复用的公开枚举：同一个枚举类 + ENUM_NAME_OVERRIDES
#    把取值哈希固定到规范组件名，后处理钩子会把所有引用去重到同一组件。
SPECTACULAR_SETTINGS = {
    "SORT_OPERATIONS": False,          # 让注册顺序真正可被交换检验
    "ENUM_NAME_OVERRIDES": {
        "DeliveryChannelEnum": "myapp.enums.DeliveryChannel",
    },
}

class NotificationSerializer(serializers.Serializer):
    channel = serializers.ChoiceField(choices=DeliveryChannel.choices,
                                      help_text="公开投递渠道，全平台同一含义。")

class PreferenceSerializer(serializers.Serializer):
    preferred_channel = serializers.ChoiceField(choices=DeliveryChannel.choices,
                                                help_text="复用同一公开枚举 DeliveryChannel。")

# 2) 取值集合相同但语义/弃用策略不同的枚举：用带 component_name 的字段子类
#    把组件身份绑定到枚举语义，绝不按取值哈希强合并；组件名跨版本/跨顺序稳定。
class FulfillmentModeField(serializers.ChoiceField):
    def __init__(self, **kw):
        kw.setdefault("choices", FulfillmentMode.choices)
        super().__init__(**kw)
FulfillmentModeField = extend_schema_field(
    {"type": "string", "enum": [v for v, _ in FulfillmentMode.choices],
     "description": build_choice_description_list(FulfillmentMode.choices)},
    component_name="FulfillmentModeEnum",
)(FulfillmentModeField)

# 3) 字段级弃用与兼容范围：deprecate_fields 打 deprecated，help_text 承载说明；
#    二者停留在字段引用处（allOf+/$ref 的同级关键字），不污染枚举组件。
@extend_schema_serializer(deprecate_fields=["legacy_mode"])
class LegacyOrderSerializer(serializers.Serializer):
    legacy_mode = LegacyFulfillmentModeField(
        help_text="【已弃用】兼容窗口 v1-v2 冻结取值，v3 移除；迁移到 Order.mode。"
    )
'''


def _short_warning_signatures(messages: Dict[str, int]) -> List[str]:
    signatures = []
    for message in messages:
        if "multiple names for the same choice set" in message:
            signatures.append("multiple-names-for-same-choice-set")
        elif "non-optimally resolvable collision" in message:
            signatures.append("non-optimal-enum-collision")
        elif "duplication issues" in message:
            signatures.append("enum-name-overrides-duplication")
        else:
            signatures.append(message[:120])
    return sorted(set(signatures))


def run_verification(evidence_dir: Optional[Path] = None) -> Dict[str, Any]:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    run_stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_id = f"run-{run_stamp}-{uuid.uuid4().hex[:6]}"
    if evidence_dir is None:
        evidence_dir = DRILL_DIR / "evidence" / run_id
    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    book = CheckBook()
    runs: Dict[str, Scenario] = {}
    run_meta: List[Dict[str, Any]] = []

    for run_key, profile_id, strategy, order in RUN_PLAN:
        scenario = generate_schema(Scenario(run_key, profile_id, strategy, order))
        runs[run_key] = scenario

        yaml_path = evidence_dir / f"schema-{run_key}.yaml"
        with yaml_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(scenario.schema, fh, allow_unicode=True, sort_keys=False, width=100)
        log_path = evidence_dir / f"stderr-{run_key}.log"
        log_path.write_text(scenario.stderr_text, encoding="utf-8")

        inv = build_inventory(scenario.schema)
        run_meta.append({
            "run_key": run_key,
            "profile": profile_id,
            "strategy": strategy,
            "registration_order": order,
            "urlconf": scenario.urlconf_name,
            "component_count": len(scenario.schema["components"]["schemas"]),
            "component_names": sorted(scenario.schema["components"]["schemas"]),
            "enum_values": inv["enum_components"],
            "warning_count": sum(scenario.warnings.values()),
            "error_count": sum(scenario.errors.values()),
            "warning_signatures": _short_warning_signatures(scenario.warnings),
            "error_signatures": _short_warning_signatures(scenario.errors),
            "schema_yaml": yaml_path.name,
            "stderr_log": log_path.name,
        })
        print(f"[generate] {run_key:<16} components={len(scenario.schema['components']['schemas']):>2} "
              f"warnings={sum(scenario.warnings.values())} errors={sum(scenario.errors.values())}")

    h_v1_a = runs["h-v1-a"]
    h_v1_b = runs["h-v1-b"]
    h_v2p_a = runs["h-v2public-a"]
    h_v2p_b = runs["h-v2public-b"]
    h_v2i_a = runs["h-v2internal-a"]
    h_v2i_b = runs["h-v2internal-b"]
    n_v1_a = runs["n-v1-a"]
    n_v1_b = runs["n-v1-b"]
    n_collision = runs["n-collision"]

    inv_v1 = build_inventory(h_v1_a.schema)
    inv_v2p = build_inventory(h_v2p_a.schema)
    inv_v2i = build_inventory(h_v2i_a.schema)
    inv_n = build_inventory(n_v1_a.schema)

    expected_v1_values = {
        "Order.mode": (CANONICAL_COMPONENTS["public_mode"], BASE_MODE_CHOICES),
        "LegacyOrder.legacy_mode": (CANONICAL_COMPONENTS["legacy_mode"], BASE_MODE_CHOICES),
        "Notification.channel": (CANONICAL_COMPONENTS["channel"], BASE_CHANNEL_CHOICES),
        "Preference.preferred_channel": (CANONICAL_COMPONENTS["channel"], BASE_CHANNEL_CHOICES),
    }

    # --- 1. 组件数量与精确组件集合（v1，顺序 A/B） ---
    expected_components_v1 = {
        CANONICAL_COMPONENTS["channel"], CANONICAL_COMPONENTS["public_mode"],
        CANONICAL_COMPONENTS["legacy_mode"], "Order", "LegacyOrder", "Notification", "Preference",
    }
    for label, scenario in (("A", h_v1_a), ("B", h_v1_b)):
        names = set(scenario.schema["components"]["schemas"])
        book.expect(
            f"h-v1-{label.lower()}-component-set",
            f"硬化契约 v1 顺序{label}：真实组件数量=7 且名称集合精确",
            names == expected_components_v1 and len(names) == 7,
            f"actual={sorted(names)}",
        )

    # --- 2. 注册顺序交换后整份 schema 深度一致（关闭操作排序的最严条件） ---
    book.expect(
        "order-swap-v1-deep-equal",
        "v1 交换端点注册顺序（A vs B，SORT_OPERATIONS=False）后 schema 完全一致",
        canonical_json(h_v1_a.schema) == canonical_json(h_v1_b.schema),
        "canonical JSON 相等" if canonical_json(h_v1_a.schema) == canonical_json(h_v1_b.schema)
        else "差异见 evidence.json",
    )
    book.expect(
        "order-swap-v2public-deep-equal",
        "v2-public 交换注册顺序后 schema 完全一致",
        canonical_json(h_v2p_a.schema) == canonical_json(h_v2p_b.schema),
    )
    book.expect(
        "order-swap-v2internal-deep-equal",
        "v2-internal 交换注册顺序后 schema 完全一致",
        canonical_json(h_v2i_a.schema) == canonical_json(h_v2i_b.schema),
    )

    # --- 3. 确实等价的公开枚举去重为单一组件，两个字段同一引用 ---
    channel_refs = inv_v1["ref_to_fields"].get(CANONICAL_COMPONENTS["channel"], [])
    channel_comp = h_v1_a.schema["components"]["schemas"].get(CANONICAL_COMPONENTS["channel"], {})
    book.expect(
        "shared-public-enum-single-component",
        "复用同一含义的公开枚举 DeliveryChannel 只生成一个组件",
        CANONICAL_COMPONENTS["channel"] in h_v1_a.schema["components"]["schemas"]
        and "ChannelEnum" not in h_v1_a.schema["components"]["schemas"]
        and "PreferredChannelEnum" not in h_v1_a.schema["components"]["schemas"],
        f"组件={sorted(n for n in h_v1_a.schema['components']['schemas'] if 'Channel' in n)}",
    )
    book.expect(
        "shared-public-enum-two-fields-same-ref",
        "Notification.channel 与 Preference.preferred_channel 展开后指向同一组件且取值相同",
        channel_refs == ["Notification.channel", "Preference.preferred_channel"]
        and inv_v1["fields"]["Notification.channel"]["values"] == [v for v, _ in BASE_CHANNEL_CHOICES]
        and inv_v1["fields"]["Preference.preferred_channel"]["values"] == [v for v, _ in BASE_CHANNEL_CHOICES]
        and inv_v1["fields"]["Notification.channel"]["ref_component"]
        == inv_v1["fields"]["Preference.preferred_channel"]["ref_component"]
        == CANONICAL_COMPONENTS["channel"],
        f"refs={channel_refs}",
    )
    book.expect(
        "shared-public-enum-values-labels",
        "公开枚举组件承载完整取值与 value-label 说明",
        channel_comp.get("enum") == [v for v, _ in BASE_CHANNEL_CHOICES]
        and "Email" in channel_comp.get("description", "") and "SMS" in channel_comp.get("description", ""),
        channel_comp.get("description", "")[:120].replace("\n", " | "),
    )

    # --- 4. 同值异义的两个枚举保持独立组件，不被按值合并 ---
    book.expect(
        "overlap-enums-remain-distinct",
        "FulfillmentModeEnum 与 LegacyFulfillmentModeEnum 取值相同但作为两个语义组件并存",
        CANONICAL_COMPONENTS["public_mode"] in h_v1_a.schema["components"]["schemas"]
        and CANONICAL_COMPONENTS["legacy_mode"] in h_v1_a.schema["components"]["schemas"]
        and inv_v1["enum_components"][CANONICAL_COMPONENTS["public_mode"]]
        == inv_v1["enum_components"][CANONICAL_COMPONENTS["legacy_mode"]]
        == [v for v, _ in BASE_MODE_CHOICES],
        "两组件 v1 取值均为 standard/express/overnight，但名称与引用各自独立",
    )

    # --- 5. 每个字段展开后的取值核对 ---
    for field_key, (expected_component, choices) in expected_v1_values.items():
        entry = inv_v1["fields"].get(field_key, {})
        expected_values = [v for v, _ in choices]
        book.expect(
            f"field-values-{field_key.replace('.', '-')}",
            f"字段 {field_key} 展开 $ref 后的取值集合正确",
            entry.get("ref_component") == expected_component and entry.get("values") == expected_values,
            f"ref={entry.get('ref_component')} values={entry.get('values')}",
        )

    # --- 6. 弃用说明与兼容范围跟随字段引用，而非枚举组件 ---
    legacy_field = inv_v1["fields"]["LegacyOrder.legacy_mode"]
    legacy_comp = h_v1_a.schema["components"]["schemas"][CANONICAL_COMPONENTS["legacy_mode"]]
    book.expect(
        "legacy-field-deprecated-and-note",
        "LegacyOrder.legacy_mode 字段级 deprecated=true 且说明含弃用策略与兼容范围",
        legacy_field["field_deprecated"] is True
        and "已弃用" in legacy_field["field_description"]
        and "兼容范围" in legacy_field["field_description"]
        and "v3 移除" in legacy_field["field_description"]
        and legacy_field["ref_component"] == CANONICAL_COMPONENTS["legacy_mode"],
        f"deprecated={legacy_field['field_deprecated']} note={legacy_field['field_description'][:80]}…",
    )
    book.expect(
        "deprecation-not-on-enum-component",
        "弃用标记不出现在被共享/复用的枚举组件上（弃用跟随实际引用）",
        legacy_comp.get("deprecated") is None
        and h_v1_a.schema["components"]["schemas"][CANONICAL_COMPONENTS["public_mode"]].get("deprecated") is None
        and channel_comp.get("deprecated") is None,
        "三个枚举组件均无 deprecated 关键字",
    )
    for field_key in ("Order.mode", "Notification.channel", "Preference.preferred_channel"):
        entry = inv_v1["fields"][field_key]
        book.expect(
            f"active-field-not-deprecated-{field_key.replace('.', '-')}",
            f"活跃字段 {field_key} 不带 deprecated",
            entry["field_deprecated"] is False,
            f"deprecated={entry['field_deprecated']}",
        )

    # --- 7. 硬化管线零警告/零错误（命名与去重均被显式固定） ---
    for run_key in ("h-v1-a", "h-v1-b", "h-v2public-a", "h-v2public-b", "h-v2internal-a", "h-v2internal-b"):
        scn = runs[run_key]
        book.expect(
            f"clean-generation-{run_key}",
            f"{run_key} 真实生成过程无 drf-spectacular 警告/错误",
            not scn.warnings and not scn.errors,
            f"warnings={_short_warning_signatures(scn.warnings)} errors={_short_warning_signatures(scn.errors)}",
        )

    # --- 8. v2-public：公开枚举新增 drone，契约变化被精确归因 ---
    v2p_public_values = inv_v2p["enum_components"][CANONICAL_COMPONENTS["public_mode"]]
    book.expect(
        "v2-public-new-value-added",
        "v2-public 的 FulfillmentModeEnum 新增 drone 且组件名保持不变",
        v2p_public_values == [v for v, _ in BASE_MODE_CHOICES] + [PUBLIC_MODE_V2_ADD[0]]
        and inv_v2p["fields"]["Order.mode"]["values"] == v2p_public_values
        and CANONICAL_COMPONENTS["public_mode"] in h_v2p_a.schema["components"]["schemas"],
        f"values={v2p_public_values}",
    )
    unchanged_components = [
        CANONICAL_COMPONENTS["channel"], CANONICAL_COMPONENTS["legacy_mode"],
        "Notification", "Preference", "LegacyOrder",
    ]
    others_unchanged = all(
        canonical_json(h_v1_a.schema["components"]["schemas"][name])
        == canonical_json(h_v2p_a.schema["components"]["schemas"][name])
        for name in unchanged_components
    )
    book.expect(
        "v2-public-only-target-changes",
        "v2-public 中渠道/遗留枚举及其余序列化器组件与 v1 逐字节一致",
        others_unchanged,
        "DeliveryChannelEnum / LegacyFulfillmentModeEnum / Notification / Preference / LegacyOrder 未变",
    )
    diff_public = diff_contract(h_v1_a, h_v2p_a)
    attr_public = attribute_changes(diff_public, h_v2p_a)
    changed_enum_comps = [c["component"] for c in diff_public["component_changes"] if c["kind"] == "enum"]
    changed_field_keys = [f["field_key"] for f in diff_public["field_changes"]]
    public_attr = next((a for a in attr_public if a["component"] == CANONICAL_COMPONENTS["public_mode"]), None)
    book.expect(
        "diff-attribution-public",
        "v1→v2-public 差异归因：仅 FulfillmentModeEnum / Order.mode / GET /orders/ 改变",
        changed_enum_comps == [CANONICAL_COMPONENTS["public_mode"]]
        and changed_field_keys == ["Order.mode"]
        and public_attr is not None
        and public_attr["operations"] == ["GET /orders/"]
        and public_attr["client_surfaces"] == ["partner"]
        and public_attr["values_added"] == ["drone"],
        json.dumps({"enum_components": changed_enum_comps, "fields": changed_field_keys,
                    "attribution": public_attr}, ensure_ascii=False),
    )
    # 正向对照：合作方表面指纹在公开枚举演进后应当变化（证明指纹能捕捉契约变更）
    fp_partner_v1 = surface_fingerprint(h_v1_a.schema, PARTNER_PATHS)
    fp_partner_v2p = surface_fingerprint(h_v2p_a.schema, PARTNER_PATHS)
    book.expect(
        "partner-surface-fingerprint-detects-public-change",
        "合作方表面指纹能捕捉公开枚举演进（正向对照）",
        fp_partner_v1 != fp_partner_v2p,
        "v1 与 v2-public 合作方投影指纹不同",
    )

    # --- 9. v2-internal：内部遗留枚举新增 warehouse，合作方表面不变 ---
    v2i_legacy_values = inv_v2i["enum_components"][CANONICAL_COMPONENTS["legacy_mode"]]
    book.expect(
        "v2-internal-new-value-isolated",
        "v2-internal 的 LegacyFulfillmentModeEnum 新增 warehouse，名称稳定",
        v2i_legacy_values == [v for v, _ in BASE_MODE_CHOICES] + [INTERNAL_LEGACY_V2_ADD[0]]
        and inv_v2i["fields"]["LegacyOrder.legacy_mode"]["values"] == v2i_legacy_values
        and inv_v2i["enum_components"][CANONICAL_COMPONENTS["public_mode"]]
        == [v for v, _ in BASE_MODE_CHOICES]
        and inv_v2i["enum_components"][CANONICAL_COMPONENTS["channel"]]
        == [v for v, _ in BASE_CHANNEL_CHOICES],
        f"legacy values={v2i_legacy_values}",
    )
    fp_partner_v2i = surface_fingerprint(h_v2i_a.schema, PARTNER_PATHS)
    book.expect(
        "internal-mutation-partner-client-unchanged",
        "内部枚举新增值后，合作方三端点投影（路径+可达组件）指纹与 v1 完全一致",
        fp_partner_v1 == fp_partner_v2i,
        "partner surface fingerprint identical" if fp_partner_v1 == fp_partner_v2i
        else "partner surface drifted",
    )
    fp_internal_v1 = surface_fingerprint(h_v1_a.schema, INTERNAL_PATHS)
    fp_internal_v2i = surface_fingerprint(h_v2i_a.schema, INTERNAL_PATHS)
    book.expect(
        "internal-mutation-internal-surface-changes",
        "内部端点表面指纹如期变化（变异确实落在内部契约）",
        fp_internal_v1 != fp_internal_v2i,
    )
    diff_internal = diff_contract(h_v1_a, h_v2i_a)
    attr_internal = attribute_changes(diff_internal, h_v2i_a)
    changed_enum_comps_i = [c["component"] for c in diff_internal["component_changes"] if c["kind"] == "enum"]
    changed_field_keys_i = [f["field_key"] for f in diff_internal["field_changes"]]
    internal_attr = next((a for a in attr_internal if a["component"] == CANONICAL_COMPONENTS["legacy_mode"]), None)
    book.expect(
        "diff-attribution-internal",
        "v1→v2-internal 差异归因：仅 LegacyFulfillmentModeEnum / LegacyOrder.legacy_mode / GET /legacy-orders/",
        changed_enum_comps_i == [CANONICAL_COMPONENTS["legacy_mode"]]
        and changed_field_keys_i == ["LegacyOrder.legacy_mode"]
        and internal_attr is not None
        and internal_attr["operations"] == ["GET /legacy-orders/"]
        and internal_attr["client_surfaces"] == ["internal"]
        and internal_attr["values_added"] == ["warehouse"],
        json.dumps({"enum_components": changed_enum_comps_i, "fields": changed_field_keys_i,
                    "attribution": internal_attr}, ensure_ascii=False),
    )

    # --- 10. 对照：stock 自动命名在同值异义/异名复用上的重复与警告 ---
    n_names = set(n_v1_a.schema["components"]["schemas"])
    book.expect(
        "contrast-native-duplicates",
        "对照（默认自动命名）：复用公开枚举被拆成 ChannelEnum+PreferredChannelEnum 两个组件",
        {"ChannelEnum", "PreferredChannelEnum"} <= n_names
        and n_v1_a.schema["components"]["schemas"]["ChannelEnum"]["enum"]
        == n_v1_a.schema["components"]["schemas"]["PreferredChannelEnum"]["enum"]
        and len(n_names) == 8,
        f"components={sorted(n_names)}",
    )
    book.expect(
        "contrast-native-overlap-split-with-warning",
        "对照：同值异义的两个枚举按字段名生成 ModeEnum/LegacyModeEnum 并发出多名称警告",
        {"ModeEnum", "LegacyModeEnum"} <= n_names
        and any("multiple names for the same choice set" in m for m in n_v1_a.warnings),
        f"warnings={_short_warning_signatures(n_v1_a.warnings)}",
    )
    book.expect(
        "contrast-native-order-stable-but-no-dedup",
        "对照：stock 输出在交换顺序后也一致，但去重目标未达成（重复组件+警告）",
        canonical_json(n_v1_a.schema) == canonical_json(n_v1_b.schema),
        "顺序稳定性由组件排序/名称派生保证；语义去重仍需显式身份",
    )

    # --- 11. 对照：ENUM_NAME_OVERRIDES 按取值哈希建键，无法区分同值异义枚举 ---
    collision_names = set(n_collision.schema["components"]["schemas"])
    book.expect(
        "contrast-override-hash-collision",
        "对照：两个同值枚举写进 ENUM_NAME_OVERRIDES 触发 duplication 错误并被强合并为一个组件",
        any("duplication issues" in m for m in n_collision.errors)
        and CANONICAL_COMPONENTS["public_mode"] not in collision_names
        and CANONICAL_COMPONENTS["legacy_mode"] in collision_names
        and CANONICAL_COMPONENTS["channel"] in collision_names
        and len(collision_names) == 6,
        f"errors={_short_warning_signatures(n_collision.errors)} components={sorted(collision_names)}",
    )

    # --- 12. 真实 OpenAPI 3.0 规范校验（drf-spectacular 自带 validator + jsonschema） ---
    from drf_spectacular.validation import validate_schema

    for run_key in ("h-v1-a", "h-v1-b", "h-v2public-a", "h-v2public-b", "h-v2internal-a", "h-v2internal-b"):
        try:
            validate_schema(runs[run_key].schema)
            validation_detail = "jsonschema OpenAPI 3.0 校验通过"
            validation_ok = True
        except Exception as exc:  # noqa: BLE001
            validation_detail = f"{type(exc).__name__}: {exc}"[:300]
            validation_ok = False
        book.expect(
            f"oas-valid-{run_key}",
            f"{run_key} 产出的 OpenAPI 文档通过官方 3.0 schema 校验",
            validation_ok,
            validation_detail,
        )

    # --- 13. 合作方客户端枚举预览：内部变异前后产物逐字一致，公开演进能被生成器看到 ---
    client_dir = evidence_dir / "client-preview"
    client_dir.mkdir(exist_ok=True)
    preview_partner_v1 = render_client_enum_preview(h_v1_a.schema, PARTNER_PATHS)
    preview_partner_v2p = render_client_enum_preview(h_v2p_a.schema, PARTNER_PATHS)
    preview_partner_v2i = render_client_enum_preview(h_v2i_a.schema, PARTNER_PATHS)
    preview_internal_v2i = render_client_enum_preview(h_v2i_a.schema, INTERNAL_PATHS)
    (client_dir / "partner-enums-v1.ts").write_text(preview_partner_v1, encoding="utf-8")
    (client_dir / "partner-enums-v2-public.ts").write_text(preview_partner_v2p, encoding="utf-8")
    (client_dir / "partner-enums-v2-internal.ts").write_text(preview_partner_v2i, encoding="utf-8")
    (client_dir / "internal-enums-v2-internal.ts").write_text(preview_internal_v2i, encoding="utf-8")
    book.expect(
        "client-preview-partner-stable-under-internal-change",
        "模拟客户端生成：内部枚举变异后合作方枚举预览（TS）与 v1 逐字一致",
        preview_partner_v1 == preview_partner_v2i,
        f"partner preview bytes={len(preview_partner_v1)}",
    )
    book.expect(
        "client-preview-partner-sees-public-new-value",
        "模拟客户端生成：v2-public 的合作方枚举预览包含 drone 且组件名稳定",
        "FulfillmentModeEnum" in preview_partner_v2p and "DRONE = \"drone\"" in preview_partner_v2p
        and "LegacyFulfillmentModeEnum" not in preview_partner_v2p,
        "合作方表面不包含内部 LegacyFulfillmentModeEnum",
    )
    book.expect(
        "client-preview-internal-surface-sees-warehouse",
        "模拟客户端生成：内部表面预览包含 LegacyFulfillmentModeEnum 与 warehouse",
        "LegacyFulfillmentModeEnum" in preview_internal_v2i and "WAREHOUSE = \"warehouse\"" in preview_internal_v2i,
        "",
    )

    overall_pass = not book.failed
    report = {
        "question_id": "FB-20261205-WORK-57234",
        "run_id": run_id,
        "generated_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "environment": {
            "python": sys.version.split()[0],
            "python_executable": sys.executable,
            "drf_spectacular": drf_spectacular.__version__,
            "django": _django_version(),
            "djangorestframework": _drf_version(),
            "generator": "drf_spectacular.generators.SchemaGenerator",
            "postprocessing_hooks": ["drf_spectacular.hooks.postprocess_schema_enums"],
        },
        "summary": {
            "checks_total": len(book.checks),
            "checks_passed": book.passed_count,
            "checks_failed": len(book.failed),
            "overall_pass": overall_pass,
            "runs_total": len(run_meta),
        },
        "checks": book.checks,
        "runs": run_meta,
        "attribution": {
            "v1_to_v2_public": public_attr,
            "v1_to_v2_internal": internal_attr,
        },
        "surface_fingerprints": {
            "partner_v1": fp_partner_v1,
            "partner_v2_public": fp_partner_v2p,
            "partner_v2_internal": fp_partner_v2i,
            "internal_v1": fp_internal_v1,
            "internal_v2_internal": fp_internal_v2i,
        },
        "client_preview": {
            "files": [
                "client-preview/partner-enums-v1.ts",
                "client-preview/partner-enums-v2-public.ts",
                "client-preview/partner-enums-v2-internal.ts",
                "client-preview/internal-enums-v2-internal.ts",
            ],
            "partner_preview_v1_equals_v2_internal": preview_partner_v1 == preview_partner_v2i,
            "partner_preview_v2_public_contains_drone": 'DRONE = "drone"' in preview_partner_v2p,
        },
        "diff_v1_v2_public": _public_diff_summary(diff_public),
        "diff_v1_v2_internal": _public_diff_summary(diff_internal),
        "recommended_pattern": RECOMMENDED_PATTERN_SNIPPET,
        "artifacts_dir": str(evidence_dir),
        "schemas": {key: scn.schema for key, scn in runs.items()},
    }

    (evidence_dir / "evidence.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2, default=str), encoding="utf-8"
    )
    markdown = render_markdown(report, runs, diff_public, diff_internal)
    (evidence_dir / "DRILL_REPORT.md").write_text(markdown, encoding="utf-8")
    (DRILL_DIR / "契约核验报告.md").write_text(markdown, encoding="utf-8")

    latest_pointer = evidence_dir.parent / "LATEST.txt"
    latest_pointer.write_text(
        "\n".join([
            f"latest_run={run_id}",
            f"run_dir={evidence_dir}",
            f"checks={book.passed_count}/{len(book.checks)} pass={overall_pass}",
            f"generated_at={report['generated_at']}",
            "reproduce=./enum-contract-drill/run_drill.sh",
        ]) + "\n",
        encoding="utf-8",
    )

    print()
    for check in book.checks:
        marker = "PASS" if check["ok"] else "FAIL"
        print(f"[{marker}] {check['id']:<42} {check['name']}")
        if not check["ok"]:
            print(f"       detail: {check['detail']}")
    print()
    print(f"== {book.passed_count}/{len(book.checks)} 断言通过；overall_pass={overall_pass}")
    print(f"== 证据目录: {evidence_dir}")
    print(f"== 最新报告: {DRILL_DIR / '契约核验报告.md'}")
    return report


def _django_version() -> str:
    try:
        import django
        return django.get_version()
    except Exception:
        return "unknown"


def _drf_version() -> str:
    try:
        import rest_framework
        version = getattr(rest_framework, "__version__", None) or getattr(rest_framework, "VERSION", "unknown")
        return version if isinstance(version, str) else ".".join(str(v) for v in version[:3])
    except Exception:
        return "unknown"


def _fp_short(fingerprint: str) -> str:
    import hashlib

    return hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:12]


def render_client_enum_preview(schema: Dict[str, Any], path_names: List[str], language: str = "typescript") -> str:
    """
    模拟合作方代码生成器的枚举产物：只取指定客户端表面沿 $ref 可达的枚举组件，
    展开为稳定命名的枚举声明。用于直观证明“内部枚举更新不改变合作方客户端”。
    """
    components = schema.get("components", {}).get("schemas", {})
    reachable = reachable_component_names(schema, path_names)
    enum_names = sorted(
        name for name in reachable
        if isinstance(components.get(name), dict) and "enum" in components[name]
    )
    if language == "typescript":
        blocks = ["// Generated from the resolved OpenAPI surface (enum components only).",
                  "// Names are the canonical component names; values are expanded via $ref.", ""]
        for name in enum_names:
            values = components[name]["enum"]
            blocks.append(f"export enum {name} {{")
            for value in values:
                member = re.sub(r"[^A-Za-z0-9_]", "_", str(value)).upper()
                blocks.append(f"  {member} = {json.dumps(str(value))},")
            blocks.append("}")
            blocks.append("")
        return "\n".join(blocks)
    blocks = ["# Generated from the resolved OpenAPI surface (enum components only).", ""]
    for name in enum_names:
        values = components[name]["enum"]
        blocks.append(f"class {name}:")
        for value in values:
            member = re.sub(r"[^A-Za-z0-9_]", "_", str(value)).upper()
            blocks.append(f"    {member} = {json.dumps(str(value))}")
        blocks.append("")
    return "\n".join(blocks)


def _public_diff_summary(diff: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "component_changes": diff["component_changes"],
        "field_changes": [{k: v for k, v in fc.items() if k in (
            "field_key", "old_ref", "new_ref", "old_values", "new_values",
            "old_deprecated", "new_deprecated")} for fc in diff["field_changes"]],
        "operation_changes_raw_refs": diff["operation_changes_raw_refs"],
    }


def render_markdown(report: Dict[str, Any], runs: Dict[str, Scenario],
                    diff_public: Dict[str, Any], diff_internal: Dict[str, Any]) -> str:
    s = report["summary"]
    env = report["environment"]
    lines: List[str] = []
    add = lines.append

    add("# drf-spectacular 枚举契约两版编排核验报告")
    add("")
    add(f"- 任务编号：`{report['question_id']}`")
    add(f"- 运行 ID：`{report['run_id']}`（{report['generated_at']}）")
    add(f"- 环境：Python {env['python']} / Django {env['django']} / "
        f"djangorestframework {env['djangorestframework']} / drf-spectacular {env['drf_spectacular']}")
    add(f"- 生成器：真实 `{env['generator']}`，默认后处理钩子 `{env['postprocessing_hooks'][0]}`")
    add(f"- 结果：**{s['checks_passed']}/{s['checks_total']} 断言通过，"
        f"overall_pass={s['overall_pass']}**；共 {s['runs_total']} 次真实 schema 生成（含顺序交换与对照实验）")
    add("")

    add("## 1. 结论（先看这一节）")
    add("")
    add("剧本包含三个语义身份：两个共享同一显示值集合（v1 均为 `standard/express/overnight`）"
        "但弃用策略与字段语义不同的枚举——对外公开的 `FulfillmentModeEnum`（`Order.mode`，合作方契约，"
        "v2-public 新增 `drone`）与内部遗留的 `LegacyFulfillmentModeEnum`（`LegacyOrder.legacy_mode`，"
        "字段级弃用、兼容窗口 v1–v2 冻结、v3 移除，v2-internal 受控变异新增 `warehouse`）；"
        "以及一个复用同一含义的公开枚举 `DeliveryChannelEnum`，被 `Notification.channel` 与 "
        "`Preference.preferred_channel` 两个字段跨端点引用。")
    add("")
    add("- **等价枚举去重成立**：`DeliveryChannelEnum` 在两个不同字段名下只生成一个组件、两个 `$ref` 指向同一处；"
        "组件名由 `ENUM_NAME_OVERRIDES` 按选择集哈希固定为语义名，与注册顺序无关。")
    add("- **同值异义不被强合并**：`FulfillmentModeEnum` 与 `LegacyFulfillmentModeEnum` v1 取值完全相同，"
        "但通过带 `component_name` 的字段子类绑定各自语义身份，始终是两个独立组件、两个稳定名称。")
    add("- **弃用说明跟随实际引用**：`LegacyOrder.legacy_mode` 的 `deprecated: true` 与中文兼容范围说明"
        "位于字段属性（`allOf: [{$ref}]` 的同级关键字）；枚举组件本体不含 `deprecated`，可被任意引用安全复用。")
    add("- **名称独立于扫描先后**：在 `SORT_OPERATIONS=False`（URL 注册顺序直接决定扫描顺序）下，"
        "v1/v2-public/v2-internal 三组顺序 A/B 生成的整份 schema 规范化 JSON 完全一致；硬化管线 6 次生成零警告零错误。")
    add("- **契约变更可归因**：v1→v2-public 仅 `FulfillmentModeEnum`（+`drone`）→ `Order.mode` → "
        "`GET /orders/`（partner 表面）改变；v1→v2-internal 仅 `LegacyFulfillmentModeEnum`（+`warehouse`）→ "
        "`LegacyOrder.legacy_mode` → `GET /legacy-orders/`（internal 表面）改变；"
        "内部变异后合作方三端点投影指纹与 v1 **完全相同**，无关生成客户端不受影响。")
    add("")

    add("## 2. 真实组件数量与字段展开（硬化契约 v1，顺序 A）")
    add("")
    add("`components.schemas` 共 **7** 个：3 个枚举组件 + 4 个序列化器组件。")
    add("")
    add("| 组件 | 类型 | v1 展开取值 | 说明 |")
    add("| --- | --- | --- | --- |")
    inv = build_inventory(runs["h-v1-a"].schema)
    component_notes = {
        CANONICAL_COMPONENTS["channel"]: "公开渠道，两字段复用（真等价，去重为 1 个）",
        CANONICAL_COMPONENTS["public_mode"]: "对外履约方式，v2-public 新增 drone",
        CANONICAL_COMPONENTS["legacy_mode"]: "内部遗留路由，字段弃用，取值冻结",
    }
    for name in sorted(inv["enum_components"]):
        add(f"| `{name}` | enum | {', '.join(f'`{v}`' for v in inv['enum_components'][name])} | "
            f"{component_notes.get(name, '')} |")
    for name in ("Order", "LegacyOrder", "Notification", "Preference"):
        add(f"| `{name}` | serializer | — | 端点响应组件 |")
    add("")
    add("| 字段（实际引用） | 展开组件 | 展开取值 | 字段级 deprecated | 弃用/语义说明摘录 |")
    add("| --- | --- | --- | --- | --- |")
    for key in ["Order.mode", "LegacyOrder.legacy_mode", "Notification.channel", "Preference.preferred_channel"]:
        f = inv["fields"][key]
        note = f["field_description"].replace("\n", " ")
        if len(note) > 72:
            note = note[:72] + "…"
        add(f"| `{key}` | `{f['ref_component']}` | "
            f"{', '.join(f'`{v}`' for v in (f['values'] or []))} | "
            f"**{f['field_deprecated']}** | {note} |")
    add("")

    add("## 3. 注册顺序交换核对")
    add("")
    add("| 版本 | 顺序 A 组件数 | 顺序 B 组件数 | 整份 schema 深相等 |")
    add("| --- | --- | --- | --- |")
    for label, ka, kb in [("v1", "h-v1-a", "h-v1-b"),
                          ("v2-public", "h-v2public-a", "h-v2public-b"),
                          ("v2-internal", "h-v2internal-a", "h-v2internal-b")]:
        equal = canonical_json(runs[ka].schema) == canonical_json(runs[kb].schema)
        add(f"| {label} | {len(runs[ka].schema['components']['schemas'])} | "
            f"{len(runs[kb].schema['components']['schemas'])} | {'✅ 是' if equal else '❌ 否'} |")
    add("")
    add("顺序 B 为 `urlpatterns` 完全逆序；生成时显式设置 `SORT_OPERATIONS=False`，"
        "因此遍历顺序就是注册顺序。组件名来自固定的语义身份（`component_name` / `ENUM_NAME_OVERRIDES`），"
        "不依赖扫描先后；drf-spectacular 组件注册表最终也按名称排序输出。")
    add("")

    add("## 4. 两版响应的契约差异与归因")
    add("")
    add("### 4.1 v1 → v2-public（对外枚举新增 `drone`）")
    add("")
    add("| 变化层 | 对象 | 内容 |")
    add("| --- | --- | --- |")
    for c in diff_public["component_changes"]:
        add(f"| 枚举组件 | `{c['component']}` | 新增 {c['values_added']}，移除 {c['values_removed']} |")
    for f in diff_public["field_changes"]:
        add(f"| 字段展开 | `{f['field_key']}` | {f['old_values']} → {f['new_values']} |")
    add(f"| 归因 | `{report['attribution']['v1_to_v2_public']['component']}` | "
        f"引用字段 {report['attribution']['v1_to_v2_public']['referencing_fields']}；"
        f"操作 {report['attribution']['v1_to_v2_public']['operations']}；"
        f"表面 {report['attribution']['v1_to_v2_public']['client_surfaces']} |")
    add("")
    add("### 4.2 v1 → v2-internal（内部枚举新增 `warehouse` 受控变异）")
    add("")
    add("| 变化层 | 对象 | 内容 |")
    add("| --- | --- | --- |")
    for c in diff_internal["component_changes"]:
        add(f"| 枚举组件 | `{c['component']}` | 新增 {c['values_added']}，移除 {c['values_removed']} |")
    for f in diff_internal["field_changes"]:
        add(f"| 字段展开 | `{f['field_key']}` | {f['old_values']} → {f['new_values']} |")
    add(f"| 归因 | `{report['attribution']['v1_to_v2_internal']['component']}` | "
        f"引用字段 {report['attribution']['v1_to_v2_internal']['referencing_fields']}；"
        f"操作 {report['attribution']['v1_to_v2_internal']['operations']}；"
        f"表面 {report['attribution']['v1_to_v2_internal']['client_surfaces']} |")
    add("")
    add("客户端表面指纹（选定路径操作 + 沿 `$ref` 闭包可达组件的规范化 JSON）：")
    add("")
    add("| 表面 | v1 | v2-public | v2-internal |")
    add("| --- | --- | --- | --- |")
    fp = report["surface_fingerprints"]
    add(f"| 合作方三端点 `{PARTNER_PATHS}` | `{_fp_short(fp['partner_v1'])}` | "
        f"{'不同（捕捉到公开变更）' if fp['partner_v1'] != fp['partner_v2_public'] else '相同'} | "
        f"**{'相同（内部变更不波及）' if fp['partner_v1'] == fp['partner_v2_internal'] else '不同'}** |")
    add(f"| 内部端点 `{INTERNAL_PATHS}` | `{_fp_short(fp['internal_v1'])}` | — | "
        f"{'不同（变异生效）' if fp['internal_v1'] != fp['internal_v2_internal'] else '相同'} |")
    add("")
    add("指纹为表面投影规范化 JSON 的 sha256 前 12 位。另在证据目录 `client-preview/` 输出"
        "模拟客户端生成器的 TypeScript 枚举声明：合作方 v1 与 v2-internal 预览**逐字一致**，"
        "v2-public 预览的 `FulfillmentModeEnum` 出现 `DRONE`，而合作方表面不含内部 `LegacyFulfillmentModeEnum`。")
    add("")

    add("## 5. 对照实验：为什么不能只靠按值去重 / 默认命名")
    add("")
    add("- **stock 自动命名（`n-v1-a`）**：同一公开枚举在 `channel` 与 `preferred_channel` 两个字段名下被拆成 "
        "`ChannelEnum` 与 `PreferredChannelEnum` 两个内容相同的组件（共 8 个 schema 组件），并发出 "
        "“encountered multiple names for the same choice set” 警告；同值异义的一对被命名为 `ModeEnum` / "
        "`LegacyModeEnum`。输出虽对注册顺序稳定，但去重目标未达成、命名随字段名漂移。")
    add("- **`ENUM_NAME_OVERRIDES` 哈希键碰撞（`n-collision`）**：override 以选择集 `(value, label)` 哈希为键，"
        "两个同值异义枚举的哈希相同，配置两条同名映射触发 `ENUM_NAME_OVERRIDES has duplication issues` 错误，"
        "并把二者强合并为一个组件 —— 这正是“按值强合并破坏真实客户端契约”的机制证据。")
    add("- **结论**：真等价（同一枚举语义/类被复用）应去重并以规范名固定；仅显示值相同但语义/弃用不同的枚举，"
        "必须用 `component_name` 把组件身份绑定到语义，弃用说明放在字段引用处。")
    add("")

    add("## 6. 推荐落地方案（可直接搬到合作方交付工程）")
    add("")
    add("```python")
    add(RECOMMENDED_PATTERN_SNIPPET)
    add("```")
    add("")
    add("## 7. 复现方式与证据文件")
    add("")
    add("```sh")
    add("./enum-contract-drill/run_drill.sh            # 一键编排 9 次真实生成并执行全部断言")
    add("# 或：")
    add(".venv/bin/python enum-contract-drill/enum_contract_drill.py run")
    add(".venv/bin/python -m pytest enum-contract-drill/tests -q -o addopts=")
    add("```")
    add("")
    add(f"本次证据目录：`{report['artifacts_dir']}`")
    add("")
    add("| 文件 | 内容 |")
    add("| --- | --- |")
    add("| `evidence.json` | 完整机器报告：全部断言、9 次运行元数据、差异归因、表面指纹、9 份完整 schema |")
    add("| `DRILL_REPORT.md` / `契约核验报告.md` | 本报告（证据目录与演练根目录各一份） |")
    add("| `schema-<run_key>.yaml` | 每次运行的真实 OpenAPI 文档（可直接交给客户端生成器；硬化运行均通过 OAS 3.0 校验） |")
    add("| `stderr-<run_key>.log` | 生成过程的 drf-spectacular 警告/错误输出（硬化运行应为空） |")
    add("| `client-preview/*.ts` | 按客户端表面展开的模拟 TypeScript 枚举产物（合作方 v1/v2 对照 + 内部表面） |")
    add("")
    add("## 8. 断言明细")
    add("")
    add("| ID | 结果 | 断言 | 细节 |")
    add("| --- | --- | --- | --- |")
    for check in report["checks"]:
        detail = str(check["detail"]).replace("|", "\\|").replace("\n", " ")
        if len(detail) > 160:
            detail = detail[:160] + "…"
        add(f"| `{check['id']}` | {'✅' if check['ok'] else '❌'} | {check['name']} | {detail} |")
    add("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    evidence_dir: Optional[Path] = None
    if argv and argv[0] in ("run", "all", "verify"):
        argv = argv[1:]
    while argv:
        arg = argv.pop(0)
        if arg == "--evidence-dir" and argv:
            evidence_dir = Path(argv.pop(0))
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            print(f"未知参数: {arg}", file=sys.stderr)
            return 2
    report = run_verification(evidence_dir=evidence_dir)
    return 0 if report["summary"]["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
