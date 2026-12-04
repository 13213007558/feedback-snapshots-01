"""OpenAPI 契约加载与“实际选定操作”快照。

一个业务线路（line="widgets"）在本地保存两份契约版本（v1/v2），
每份契约都是一份完整的 OpenAPI 3.0 文档，且同一路径上登记了
getWidget / updateWidget 两个操作各自的响应范围。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from openapi_core import OpenAPI
from openapi_core.templating.paths.finders import APICallPathFinder

CONTRACTS_DIR = Path(__file__).resolve().parent / "contracts"

# 业务线路 -> 可切换的批准版本 -> 契约文件
CONTRACT_FILES: dict[str, dict[str, str]] = {
    "widgets": {
        "v1": "gateway-v1.json",
        "v2": "gateway-v2.json",
    },
}

# 演示契约里声明的固定网关原点；PathFinder 的服务器匹配需要完整 URL
GATEWAY_ORIGIN = "http://gateway.local"


@dataclass(frozen=True)
class Contract:
    """一份不可变的 OpenAPI 契约版本。"""

    line: str
    version: str
    filename: str
    raw_bytes: bytes
    spec: dict[str, Any]
    openapi: OpenAPI

    @property
    def digest(self) -> str:
        """契约文件内容指纹，用来证明第二段用的是哪一份批准版本。"""

        return hashlib.sha256(self.raw_bytes).hexdigest()

    @property
    def spec_version(self) -> str:
        return str(self.spec.get("info", {}).get("version", ""))

    def summary(self) -> dict[str, Any]:
        return {
            "line": self.line,
            "version": self.version,
            "contract": self.filename,
            "spec_version": self.spec_version,
            "digest": self.digest,
        }


@dataclass(frozen=True)
class OperationSelection:
    """请求准备阶段冻结的选定结果。

    第一段（鉴定/选路中间件）在请求准备完成时构造本对象并放入 ``flask.g``；
    第二段（输出校验中间件）只读取本对象里的 ``contract`` 与 ``operation``，
    不再回读全局“当前批准版本”，也不重新做路径/操作匹配。
    """

    contract: Contract
    method: str
    path: str
    path_template: str
    operation_id: str
    operation: Any  # jsonschema_path.SchemaPath，指向 OpenAPI operation 对象

    @property
    def version(self) -> str:
        return self.contract.version

    @property
    def digest(self) -> str:
        return self.contract.digest

    def summary(self) -> dict[str, Any]:
        return {
            "line": self.contract.line,
            "version": self.contract.version,
            "contract": self.contract.filename,
            "spec_version": self.contract.spec_version,
            "digest": self.contract.digest,
            "method": self.method.upper(),
            "path": self.path,
            "path_template": self.path_template,
            "operation_id": self.operation_id,
        }


class ContractRegistry:
    """加载并持有本地全部契约版本。"""

    def __init__(self, contracts_dir: Path | str = CONTRACTS_DIR) -> None:
        self.contracts_dir = Path(contracts_dir)
        self._contracts: dict[tuple[str, str], Contract] = {}
        self._load()

    def _load(self) -> None:
        for line, versions in CONTRACT_FILES.items():
            for version, filename in versions.items():
                path = self.contracts_dir / filename
                raw_bytes = path.read_bytes()
                spec = json.loads(raw_bytes.decode("utf-8"))
                # OpenAPI.from_dict 会顺手做一次 spec 校验，契约写错会立刻暴露
                openapi = OpenAPI.from_dict(spec)
                self._contracts[(line, version)] = Contract(
                    line=line,
                    version=version,
                    filename=filename,
                    raw_bytes=raw_bytes,
                    spec=spec,
                    openapi=openapi,
                )

    def versions(self, line: str) -> list[str]:
        return list(CONTRACT_FILES.get(line, {}).keys())

    def get(self, line: str, version: str) -> Contract:
        try:
            return self._contracts[(line, version)]
        except KeyError:
            known = ", ".join(self.versions(line))
            raise KeyError(
                f"unknown approved version {line!r}/{version!r}; known: {known}"
            ) from None

    def select_operation(
        self,
        method: str,
        path: str,
        line: str = "widgets",
        version: str = "v1",
    ) -> OperationSelection:
        """按当前批准版本的契约解析实际命中的操作并冻结快照。"""

        contract = self.get(line, version)
        finder = APICallPathFinder(contract.openapi.spec)
        # openapi-core 的操作键是小写（get/put/...），且服务器匹配吃完整 URL
        found = finder.find(method.lower(), f"{GATEWAY_ORIGIN}{path}")
        path_item, operation, _server, path_result, _server_result = found
        operation_id = (operation / "operationId").read_str()
        path_template = path_result.pattern
        return OperationSelection(
            contract=contract,
            method=method.upper(),
            path=path,
            path_template=path_template,
            operation_id=operation_id,
            operation=operation,
        )
