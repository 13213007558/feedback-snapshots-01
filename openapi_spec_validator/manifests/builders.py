"""Build per-operation deployment manifests from OpenAPI 3 specs."""

import string
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass

from jsonschema_path.paths import SchemaPath

from openapi_spec_validator.manifests.datatypes import CandidateStatus
from openapi_spec_validator.manifests.datatypes import DeclarationLevel
from openapi_spec_validator.manifests.datatypes import DeclarationLocation
from openapi_spec_validator.manifests.datatypes import DeploymentManifest
from openapi_spec_validator.manifests.datatypes import OperationManifest
from openapi_spec_validator.manifests.datatypes import ServerCandidate

HTTP_METHODS = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)
V32_EXTRA_OPERATIONS = "additionalOperations"


@dataclass(frozen=True)
class _RawRef:
    ref: str
    has_siblings: bool


def _pointer(parts: Sequence[str | int]) -> str:
    if not parts:
        return ""
    escaped = [
        str(part).replace("~", "~0").replace("/", "~1") for part in parts
    ]
    return "/" + "/".join(escaped)


def _source_uri(node_path: SchemaPath) -> str:
    with node_path.resolve() as resolved:
        return str(resolved.resolver._base_uri)


def _as_mapping(value: object) -> Mapping[str, object]:
    if isinstance(value, Mapping):
        return value
    return {}


class DeploymentManifestBuilder:
    """Resolve effective server declarations for every operation."""

    def __init__(self, schema_path: SchemaPath) -> None:
        self.schema_path = schema_path
        self.base_uri = schema_path.base_uri

    def build(self) -> DeploymentManifest:
        operations: list[OperationManifest] = []
        if "paths" not in self.schema_path:
            return DeploymentManifest(base_uri=self.base_uri)
        paths = self.schema_path / "paths"
        for raw_path, path_item in paths.str_items():
            raw_item = self._raw_node(("paths", raw_path))
            ref = self._extract_ref(raw_item)
            ambiguity = self._path_ambiguity_reasons(ref, raw_item)
            path_servers = self._path_servers(raw_path, path_item, ref)
            for method, operation in self._iter_operations(path_item):
                operations.append(
                    self._build_operation(
                        raw_path,
                        method,
                        operation,
                        path_servers,
                        ambiguity,
                    )
                )
        return DeploymentManifest(
            base_uri=self.base_uri,
            operations=tuple(operations),
        )

    def _raw_node(self, parts: Sequence[str | int]) -> object:
        accessor = self.schema_path.accessor
        return accessor._get_node(accessor.node, tuple(parts))

    def _extract_ref(self, raw_item: object) -> _RawRef | None:
        item = _as_mapping(raw_item)
        ref = item.get("$ref")
        if not isinstance(ref, str):
            return None
        siblings = [key for key in item if key != "$ref"]
        return _RawRef(ref=ref, has_siblings=bool(siblings))

    def _path_ambiguity_reasons(
        self, ref: _RawRef | None, raw_item: object
    ) -> tuple[str, ...]:
        if ref is None or not ref.has_siblings:
            return ()
        item = _as_mapping(raw_item)
        sibling_keys = sorted(str(key) for key in item if key != "$ref")
        return (
            "path item declares '$ref' together with sibling keys "
            f"({', '.join(sibling_keys)}); OpenAPI 3.0 ignores reference "
            "siblings while OpenAPI 3.1 forbids them, so the override "
            "rule is not unambiguous",
        )

    def _path_servers(
        self,
        raw_path: str,
        path_item: SchemaPath,
        ref: _RawRef | None,
    ) -> tuple[ServerCandidate, ...]:
        if "servers" not in path_item:
            return ()
        servers_path = path_item / "servers"
        source_uri = _source_uri(servers_path)
        ref_value = ref.ref if ref is not None else None
        return tuple(
            self._build_candidate(
                server_path,
                DeclarationLevel.PATH,
                source_uri,
                pointer_parts=("paths", raw_path, "servers", index),
                ref=ref_value,
                ambiguity_reasons=(),
            )
            for index, server_path in enumerate(servers_path)
        )

    def _iter_operations(
        self, path_item: SchemaPath
    ) -> list[tuple[str, SchemaPath]]:
        operations: list[tuple[str, SchemaPath]] = []
        for key, node in path_item.str_items():
            if key in HTTP_METHODS:
                operations.append((key.upper(), node))
            elif key == V32_EXTRA_OPERATIONS:
                for name, extra in node.str_items():
                    operations.append((str(name).upper(), extra))
        return operations

    def _build_operation(
        self,
        raw_path: str,
        method: str,
        operation: SchemaPath,
        path_servers: tuple[ServerCandidate, ...],
        ambiguity: tuple[str, ...],
    ) -> OperationManifest:
        operation_id = self._read_operation_id(operation)
        if "servers" in operation:
            effective_level = DeclarationLevel.OPERATION
            candidates = self._operation_servers(raw_path, method, operation)
        elif path_servers:
            effective_level = DeclarationLevel.PATH
            candidates = tuple(
                self._with_ambiguity(candidate, ambiguity)
                for candidate in path_servers
            )
        else:
            effective_level = DeclarationLevel.ROOT
            candidates = tuple(
                self._with_ambiguity(candidate, ambiguity)
                for candidate in self._root_servers()
            )
        return OperationManifest(
            path=raw_path,
            method=method,
            operation_id=operation_id,
            effective_level=effective_level,
            candidates=candidates,
        )

    def _read_operation_id(self, operation: SchemaPath) -> str | None:
        if "operationId" not in operation:
            return None
        value = (operation / "operationId").read_value()
        return value if isinstance(value, str) else None

    def _operation_servers(
        self, raw_path: str, method: str, operation: SchemaPath
    ) -> tuple[ServerCandidate, ...]:
        servers_path = operation / "servers"
        source_uri = _source_uri(servers_path)
        method_key = method.lower()
        return tuple(
            self._build_candidate(
                server_path,
                DeclarationLevel.OPERATION,
                source_uri,
                pointer_parts=(
                    "paths",
                    raw_path,
                    method_key,
                    "servers",
                    index,
                ),
                ref=None,
                ambiguity_reasons=(),
            )
            for index, server_path in enumerate(servers_path)
        )

    def _root_servers(self) -> tuple[ServerCandidate, ...]:
        if "servers" not in self.schema_path:
            return ()
        servers_path = self.schema_path / "servers"
        return tuple(
            self._build_candidate(
                server_path,
                DeclarationLevel.ROOT,
                self.base_uri,
                pointer_parts=("servers", index),
                ref=None,
                ambiguity_reasons=(),
            )
            for index, server_path in enumerate(servers_path)
        )

    def _with_ambiguity(
        self,
        candidate: ServerCandidate,
        ambiguity: tuple[str, ...],
    ) -> ServerCandidate:
        if not ambiguity:
            return candidate
        return ServerCandidate(
            template=candidate.template,
            status=CandidateStatus.AMBIGUOUS,
            location=candidate.location,
            addresses=(),
            missing_variables=candidate.missing_variables,
            ambiguity_reasons=candidate.ambiguity_reasons + ambiguity,
        )

    def _build_candidate(
        self,
        server_path: SchemaPath,
        level: DeclarationLevel,
        source_uri: str,
        pointer_parts: Sequence[str | int],
        ref: str | None,
        ambiguity_reasons: tuple[str, ...],
    ) -> ServerCandidate:
        template = (server_path / "url").read_str()
        location = DeclarationLocation(
            level=level,
            json_pointer=_pointer(pointer_parts),
            source_uri=source_uri,
            ref=ref,
        )
        variables = self._read_variables(server_path)
        missing = tuple(
            name
            for name in self._template_variables(template)
            if name not in variables or not variables[name]
        )
        if ambiguity_reasons:
            return ServerCandidate(
                template=template,
                status=CandidateStatus.AMBIGUOUS,
                location=location,
                addresses=(),
                missing_variables=missing,
                ambiguity_reasons=ambiguity_reasons,
            )
        if missing:
            return ServerCandidate(
                template=template,
                status=CandidateStatus.UNENUMERABLE,
                location=location,
                addresses=(),
                missing_variables=missing,
            )
        address = self._substitute(template, variables)
        return ServerCandidate(
            template=template,
            status=CandidateStatus.KNOWN,
            location=location,
            addresses=(address,),
        )

    def _read_variables(self, server_path: SchemaPath) -> Mapping[str, str]:
        if "variables" not in server_path:
            return {}
        result: dict[str, str] = {}
        for name, variable in (server_path / "variables").str_items():
            default = variable / "default"
            if "default" in variable:
                result[name] = default.read_str()
        return result

    def _template_variables(self, template: str) -> list[str]:
        formatter = string.Formatter()
        names = [
            field_name
            for _, field_name, _, _ in formatter.parse(template)
            if field_name
        ]
        return list(dict.fromkeys(names))

    def _substitute(self, template: str, variables: Mapping[str, str]) -> str:
        formatter = string.Formatter()
        return formatter.vformat(template, (), dict(variables))
