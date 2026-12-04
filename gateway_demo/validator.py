"""响应校验：两条入口共用同一套问题提取逻辑。

1. ``validate_response`` —— 普通的独立响应校验入口，不依赖 Flask、
   不依赖请求生命周期里的 ``g``。现有调用方只要给出契约（或契约版本）、
   方法/路径、状态码和响应体即可使用。
2. ``validate_with_selection`` —— 网关第二段中间件使用：直接消费第一段
   冻结的 :class:`OperationSelection`，复用实际选定的操作与批准版本快照，
   不再重新匹配操作、不再读取当前全局配置。

底层校验全部交给仓库内的 openapi_core（真实 OpenAPI 3.0 schema 校验），
本模块只负责把异常归一化成“可定位的核对结果”。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Union

from gateway_demo.contracts import Contract, ContractRegistry, OperationSelection


@dataclass
class ValidationIssue:
    """一条核对失败；``location`` 是面向响应的定位（JSON Pointer 风格）。"""

    location: str
    message: str
    error_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "message": self.message,
            "error_type": self.error_type,
        }


@dataclass
class ResponseCheckReport:
    ok: bool
    status_code: int
    issues: list[ValidationIssue] = field(default_factory=list)
    selection: Optional[dict[str, Any]] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status_code": self.status_code,
            "issues": [issue.to_dict() for issue in self.issues],
            "selection": self.selection,
        }


Payload = Union[bytes, str, dict[str, Any], list[Any], None]


def _json_pointer(path_parts: Any) -> str:
    parts: list[str] = []
    for part in path_parts or ():
        token = str(part).replace("~", "~0").replace("/", "~1")
        parts.append(token)
    return "/" + "/".join(parts) if parts else "/"


_REQUIRED_RE = re.compile(r"^'([^']+)' is a required property")
_ADDITIONAL_RE = re.compile(r"Additional properties are not allowed \('([^']+)'")


def _issue_from_schema_error(schema_error: Mapping[str, Any], fallback_type: str) -> ValidationIssue:
    path = list(schema_error.get("path", []) or [])
    location = _json_pointer(path)
    message = str(schema_error.get("message", ""))
    if location == "/":
        # jsonschema 对 required/additionalProperties 报在对象层（path 为空），
        # 从消息里把肇事字段补成精确指针。
        match = _REQUIRED_RE.match(message) or _ADDITIONAL_RE.search(message)
        if match:
            location = "/" + match.group(1)
    return ValidationIssue(
        location=location,
        message=message,
        error_type=fallback_type,
    )


def _issues_from_error(error: Exception, status_code: int) -> list[ValidationIssue]:
    details = getattr(error, "details", None)
    if details and details.get("schema_errors"):
        error_type = details.get("error_type") or type(error).__name__
        return [
            _issue_from_schema_error(schema_error, error_type)
            for schema_error in details["schema_errors"]
        ]

    class_name = type(error).__name__
    if "ResponseFinder" in class_name or "ResponseNotFound" in class_name:
        available = getattr(error, "availableresponses", None)
        message = str(error)
        if available:
            message = f"{message}; registered responses: {list(available)}"
        return [ValidationIssue(location="/status", message=message, error_type=class_name)]

    if class_name == "MissingData":
        return [ValidationIssue(location="/body", message=str(error), error_type=class_name)]

    return [ValidationIssue(location="/", message=str(error), error_type=class_name)]


def _coerce_data(payload: Payload) -> tuple[bytes, str]:
    if payload is None:
        return b"", "application/json"
    if isinstance(payload, bytes):
        return payload, "application/json"
    if isinstance(payload, str):
        return payload.encode("utf-8"), "application/json"
    return json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json"


def _run_validator(
    selection: OperationSelection,
    status_code: int,
    data: bytes,
    headers: Mapping[str, str],
    content_type: str,
) -> list[ValidationIssue]:
    # 复用接缝：直接把第一段冻结的 operation SchemaPath 交给响应校验器的
    # 核心核对循环。库默认的 iter_errors(request, response) 会在这里
    # 重新 _find_path(request)，而我们刻意绕过它——操作与版本都以快照为准。
    validator = selection.contract.openapi.response_validator
    errors = list(
        validator._iter_errors(  # noqa: SLF001 - 演示固定使用仓库内 0.23.1 的复用接缝
            status_code,
            data,
            dict(headers),
            content_type,
            selection.operation,
        )
    )
    issues: list[ValidationIssue] = []
    for error in errors:
        issues.extend(_issues_from_error(error, status_code))
    return issues


def validate_with_selection(
    selection: OperationSelection,
    status_code: int,
    payload: Payload = None,
    headers: Optional[Mapping[str, str]] = None,
    content_type: str = "application/json",
) -> ResponseCheckReport:
    """第二段中间件入口：复用已选定操作与批准版本快照。"""

    data, default_mimetype = _coerce_data(payload)
    issues = _run_validator(
        selection,
        status_code,
        data,
        headers or {},
        content_type or default_mimetype,
    )
    return ResponseCheckReport(
        ok=not issues,
        status_code=status_code,
        issues=issues,
        selection=selection.summary(),
    )


def validate_response(
    contract: Union[Contract, ContractRegistry, str],
    method: str,
    path: str,
    status_code: int,
    payload: Payload = None,
    headers: Optional[Mapping[str, str]] = None,
    content_type: str = "application/json",
    *,
    line: str = "widgets",
    version: str = "v1",
    registry: Optional[ContractRegistry] = None,
) -> ResponseCheckReport:
    """普通独立入口：给定契约与请求/响应事实直接核对，可供现有调用方使用。

    与网关中间件路径的区别：这里会按传入的契约**现场解析**操作
    （等价于 openapi_core 标准 ``validate_response`` 的行为），
    不读取任何请求级状态。

    ``contract`` 可以是 :class:`Contract`、:class:`ContractRegistry`
    （配合 ``line/version``）或版本字符串（如 ``"v2"``，使用内置注册表）。
    """

    if isinstance(contract, Contract):
        selection = _select_on_contract(contract, method, path)
    elif isinstance(contract, ContractRegistry):
        selection = contract.select_operation(method, path, line=line, version=version)
    else:
        reg = registry or ContractRegistry()
        selection = reg.select_operation(method, path, line=line, version=str(contract))

    data, default_mimetype = _coerce_data(payload)
    issues = _run_validator(
        selection,
        status_code,
        data,
        headers or {},
        content_type or default_mimetype,
    )
    return ResponseCheckReport(
        ok=not issues,
        status_code=status_code,
        issues=issues,
        selection=selection.summary(),
    )


def _select_on_contract(contract: Contract, method: str, path: str) -> OperationSelection:
    from openapi_core.templating.paths.finders import APICallPathFinder
    from gateway_demo.contracts import GATEWAY_ORIGIN

    found = APICallPathFinder(contract.openapi.spec).find(
        method.lower(), f"{GATEWAY_ORIGIN}{path}"
    )
    _path_item, operation, _server, path_result, _server_result = found
    return OperationSelection(
        contract=contract,
        method=method.upper(),
        path=path,
        path_template=path_result.pattern,
        operation_id=(operation / "operationId").read_str(),
        operation=operation,
    )
