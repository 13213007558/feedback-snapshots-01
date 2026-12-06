import asyncio
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Any, Callable, Optional, Union

import grpc
import grpc.aio
from grpc_interceptor import ClientCallDetails, ClientInterceptor

from authzed.api.v1.core_pb2 import (
    AlgebraicSubjectSet,
    ContextualizedCaveat,
    Cursor,
    DirectSubjectSet,
    ObjectReference,
    PermissionRelationshipTree,
    Relationship,
    RelationshipUpdate,
    SubjectReference,
    ZedToken,
)
from authzed.api.v1.error_reason_pb2 import ErrorReason
from authzed.api.v1.experimental_service_pb2 import (
    BulkCheckPermissionPair,
    BulkCheckPermissionRequest,
    BulkCheckPermissionRequestItem,
    BulkCheckPermissionResponse,
    BulkCheckPermissionResponseItem,
    BulkExportRelationshipsRequest,
    BulkExportRelationshipsResponse,
    BulkImportRelationshipsRequest,
    BulkImportRelationshipsResponse,
)
from authzed.api.v1.experimental_service_pb2_grpc import ExperimentalServiceStub
from authzed.api.v1.permission_service_pb2 import (
    CheckBulkPermissionsPair,
    CheckBulkPermissionsRequest,
    CheckBulkPermissionsRequestItem,
    CheckBulkPermissionsResponse,
    CheckBulkPermissionsResponseItem,
    CheckPermissionRequest,
    CheckPermissionResponse,
    Consistency,
    DeleteRelationshipsRequest,
    DeleteRelationshipsResponse,
    ExpandPermissionTreeRequest,
    ExpandPermissionTreeResponse,
    LookupResourcesRequest,
    LookupResourcesResponse,
    LookupSubjectsRequest,
    LookupSubjectsResponse,
    Precondition,
    ReadRelationshipsRequest,
    ReadRelationshipsResponse,
    RelationshipFilter,
    SubjectFilter,
    WriteRelationshipsRequest,
    WriteRelationshipsResponse,
)
from authzed.api.v1.permission_service_pb2_grpc import PermissionsServiceStub
from authzed.api.v1.schema_service_pb2 import (
    ComputablePermissionsRequest,
    ComputablePermissionsResponse,
    DependentRelationsRequest,
    DependentRelationsResponse,
    DiffSchemaRequest,
    DiffSchemaResponse,
    ReadSchemaRequest,
    ReadSchemaResponse,
    ReflectionCaveat,
    ReflectionCaveatParameter,
    ReflectionCaveatParameterTypeChange,
    ReflectionDefinition,
    ReflectionPermission,
    ReflectionRelation,
    ReflectionRelationReference,
    ReflectionRelationSubjectTypeChange,
    ReflectionSchemaFilter,
    ReflectionSchemaDiff,
    ReflectionTypeReference,
    ReflectSchemaRequest,
    ReflectSchemaResponse,
    WriteSchemaRequest,
    WriteSchemaResponse,
)
from authzed.api.v1.schema_service_pb2_grpc import SchemaServiceStub
from authzed.api.v1.watch_service_pb2 import WatchRequest, WatchResponse
from authzed.api.v1.watch_service_pb2_grpc import WatchServiceStub


# Metadata keys owned by the gRPC transport / channel authentication rather
# than by the application's business labels. The policy never governs or
# strips these, so credentials attached to the channel keep working unchanged.
_TRANSPORT_MANAGED_METADATA_KEYS = frozenset({"authorization"})
_TRANSPORT_MANAGED_METADATA_PREFIXES = ("grpc-",)

MetadataPolicyRules = Mapping[str, Collection[str]]
MetadataPolicyLike = Union["MetadataPolicy", MetadataPolicyRules, None]


class MetadataPolicyError(grpc.RpcError):
    """
    Raised before an RPC enters the channel when its business metadata violates
    the :class:`MetadataPolicy` declared for the real RPC method.

    The offending call is never dispatched to the underlying channel. The
    exception carries the concrete method identity, the rejected metadata key
    and the keys allowed for that method so callers and tests can identify the
    rejection without inspecting logs.
    """

    def __init__(self, method: str, key: str, allowed_keys: Collection[str]):
        self.method = method
        self.metadata_key = key
        self.allowed_keys: tuple[str, ...] = tuple(sorted(allowed_keys))
        self.status_code = grpc.StatusCode.PERMISSION_DENIED
        allowed = ", ".join(self.allowed_keys) or "<none>"
        super().__init__(
            f"Business metadata key {key!r} is not allowed for RPC {method!r} "
            f"by the client metadata policy; allowed keys for this method: {allowed}"
        )

    def code(self) -> grpc.StatusCode:
        return self.status_code

    def details(self) -> str:
        return str(self)


def _normalize_metadata_key(key: str) -> str:
    # gRPC metadata keys are case-insensitive and conventionally lowercase.
    return key.lower()


def _method_identity_candidates(method: str) -> list[str]:
    """
    Return every identity under which a real gRPC method can be declared.

    The wire identity is the full path (``/package.Service/Method``). Rules may
    instead use the dotted service name (``package.Service/Method``), the short
    service name (``Service/Method``) or the bare RPC name (``Method``).
    """
    identity = method.strip()
    if not identity:
        raise ValueError("RPC method identity must not be empty")
    with_leading_slash = identity.startswith("/")
    if with_leading_slash:
        identity = identity[1:]
    segments = identity.split("/")
    if len(segments) == 1:
        return [f"::{segments[0]}"]
    service, rpc_name = segments[0], segments[1]
    short_service = service.split(".")[-1]
    candidates = [
        f"{service}/{rpc_name}",
        f"{short_service}/{rpc_name}",
        f"::{rpc_name}",
    ]
    if with_leading_slash:
        candidates.append(f"/{service}/{rpc_name}")
    # Preserve order while removing duplicates.
    return list(dict.fromkeys(candidates))


def _metadata_key_allowed(key: str, allowed_keys: frozenset[str]) -> bool:
    normalized = _normalize_metadata_key(key)
    if normalized in allowed_keys:
        return True
    # A rule declared for the textual label also covers its binary (-bin) form,
    # whose value is bytes; the raw entry is still forwarded untouched.
    if normalized.endswith("-bin") and normalized[:-4] in allowed_keys:
        return True
    return False


class MetadataPolicy:
    """
    Declares the business metadata labels that may be forwarded for each real
    gRPC RPC method.

    ``rules`` maps a method identity (full gRPC path, ``Service/Method`` or bare
    method name) to the collection of metadata keys allowed on calls to that
    method. Enforcement happens at the channel call boundary, i.e. on the
    metadata that would actually reach the channel. Allowed metadata entries
    are forwarded exactly as supplied: repeated keys keep their order and
    ``-bin`` values keep their ``bytes`` type. A violation raises
    :class:`MetadataPolicyError` before the call reaches the channel.

    Methods that have no rule are left unconstrained, so a policy can lock down
    selected operations (for example ``CheckPermission`` and ``Watch``) without
    affecting the rest of the client.
    """

    def __init__(
        self,
        rules: Optional[Union[MetadataPolicyRules, Iterable[tuple[str, Collection[str]]]]] = None,
    ):
        self._rules: dict[str, frozenset[str]] = {}
        if rules is not None:
            rule_items: Iterable[tuple[str, Collection[str]]] = (
                rules.items() if isinstance(rules, Mapping) else rules
            )
            for method, allowed_keys in rule_items:
                self.add_rule(method, allowed_keys)

    @classmethod
    def coerce(cls, policy: MetadataPolicyLike) -> Optional["MetadataPolicy"]:
        if policy is None or isinstance(policy, MetadataPolicy):
            return policy
        return cls(policy)

    def add_rule(self, method: str, allowed_keys: Collection[str]) -> "MetadataPolicy":
        normalized = frozenset(_normalize_metadata_key(key) for key in allowed_keys)
        for candidate in _method_identity_candidates(method):
            self._rules[candidate] = normalized
        return self

    def allowed_keys_for(self, method: str) -> Optional[frozenset[str]]:
        for candidate in _method_identity_candidates(method):
            if candidate in self._rules:
                return self._rules[candidate]
        return None

    def enforce(
        self, method: str, metadata: Optional[Sequence[tuple[str, Union[str, bytes]]]]
    ) -> None:
        """
        Validate ``metadata`` for the real ``method`` path.

        Does not mutate or filter the metadata; raises
        :class:`MetadataPolicyError` on the first business label that the
        method's rule does not permit.
        """
        if not metadata:
            return
        allowed_keys = self.allowed_keys_for(method)
        if allowed_keys is None:
            # No declaration for this operation: the policy opts in per method.
            return
        for entry in metadata:
            key = entry[0]
            normalized_key = _normalize_metadata_key(key)
            if normalized_key in _TRANSPORT_MANAGED_METADATA_KEYS:
                continue
            if normalized_key.startswith(_TRANSPORT_MANAGED_METADATA_PREFIXES):
                continue
            if _metadata_key_allowed(key, allowed_keys):
                continue
            raise MetadataPolicyError(method=method, key=key, allowed_keys=allowed_keys)

    def wrap_sync_channel(self, channel: grpc.Channel) -> "_SyncMetadataPolicyChannel":
        return _SyncMetadataPolicyChannel(channel, self)

    def wrap_async_channel(self, channel: "grpc.aio.Channel") -> "_AsyncMetadataPolicyChannel":
        return _AsyncMetadataPolicyChannel(channel, self)


class _SyncPolicyMultiCallable:
    """Wraps a synchronous channel multi-callable and enforces the policy first."""

    def __init__(self, multi_callable: Any, policy: MetadataPolicy, method: str):
        self._multi_callable = multi_callable
        self._policy = policy
        self._method = method

    def __call__(
        self,
        request_or_iterator: Any,
        timeout: Optional[float] = None,
        metadata: Optional[Sequence[tuple[str, Union[str, bytes]]]] = None,
        credentials: Optional[grpc.CallCredentials] = None,
        wait_for_ready: Optional[bool] = None,
        compression: Optional[grpc.Compression] = None,
    ) -> Any:
        self._policy.enforce(self._method, metadata)
        return self._multi_callable(
            request_or_iterator,
            timeout=timeout,
            metadata=metadata,
            credentials=credentials,
            wait_for_ready=wait_for_ready,
            compression=compression,
        )


class _AsyncAwaitablePolicyMultiCallable:
    """Wraps an async multi-callable whose ``__call__`` yields an awaitable."""

    def __init__(self, multi_callable: Any, policy: MetadataPolicy, method: str):
        self._multi_callable = multi_callable
        self._policy = policy
        self._method = method

    async def __call__(
        self,
        request_or_iterator: Any,
        timeout: Optional[float] = None,
        metadata: Optional[Sequence[tuple[str, Union[str, bytes]]]] = None,
        credentials: Optional[grpc.CallCredentials] = None,
        wait_for_ready: Optional[bool] = None,
        compression: Optional[grpc.Compression] = None,
    ) -> Any:
        self._policy.enforce(self._method, metadata)
        return await self._multi_callable(
            request_or_iterator,
            timeout=timeout,
            metadata=metadata,
            credentials=credentials,
            wait_for_ready=wait_for_ready,
            compression=compression,
        )


class _AsyncStreamPolicyMultiCallable:
    """Wraps an async streaming multi-callable returning an async iterator."""

    def __init__(self, multi_callable: Any, policy: MetadataPolicy, method: str):
        self._multi_callable = multi_callable
        self._policy = policy
        self._method = method

    def __call__(
        self,
        request_or_iterator: Any,
        timeout: Optional[float] = None,
        metadata: Optional[Sequence[tuple[str, Union[str, bytes]]]] = None,
        credentials: Optional[grpc.CallCredentials] = None,
        wait_for_ready: Optional[bool] = None,
        compression: Optional[grpc.Compression] = None,
    ) -> Any:
        # Enforce eagerly so a rejection is raised at the call site and the
        # underlying streaming RPC / channel is never started.
        self._policy.enforce(self._method, metadata)
        return self._multi_callable(
            request_or_iterator,
            timeout=timeout,
            metadata=metadata,
            credentials=credentials,
            wait_for_ready=wait_for_ready,
            compression=compression,
        )


class _SyncMetadataPolicyChannel:
    """
    Channel proxy for synchronous clients.

    The generated stubs bind their RPC methods through ``unary_*`` here; the
    proxy validates the final per-call metadata against the real method path
    before delegating to the wrapped (real or fake) channel.
    """

    def __init__(self, channel: grpc.Channel, policy: MetadataPolicy):
        self._policy_channel = channel
        self._policy = policy

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.unary_unary(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _SyncPolicyMultiCallable(multi_callable, self._policy, method)

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.unary_stream(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _SyncPolicyMultiCallable(multi_callable, self._policy, method)

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.stream_unary(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _SyncPolicyMultiCallable(multi_callable, self._policy, method)

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.stream_stream(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _SyncPolicyMultiCallable(multi_callable, self._policy, method)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._policy_channel, name)


class _AsyncMetadataPolicyChannel:
    """Channel proxy for ``grpc.aio`` clients with the same policy boundary."""

    def __init__(self, channel: "grpc.aio.Channel", policy: MetadataPolicy):
        self._policy_channel = channel
        self._policy = policy

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.unary_unary(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _AsyncAwaitablePolicyMultiCallable(multi_callable, self._policy, method)

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.unary_stream(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _AsyncStreamPolicyMultiCallable(multi_callable, self._policy, method)

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.stream_unary(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _AsyncAwaitablePolicyMultiCallable(multi_callable, self._policy, method)

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        multi_callable = self._policy_channel.stream_stream(
            method, request_serializer, response_deserializer, **kwargs
        )
        return _AsyncStreamPolicyMultiCallable(multi_callable, self._policy, method)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._policy_channel, name)


class Client(SchemaServiceStub, PermissionsServiceStub, ExperimentalServiceStub, WatchServiceStub):
    """
    v1 Authzed gRPC API client - Auto-detects sync or async depending on if initialized within an event loop

    Args:
        target: gRPC target address. Ignored when ``channel`` is supplied.
        credentials: Channel credentials (for example
            :func:`grpcutil.bearer_token_credentials`). Channel authentication
            is always kept as configured and is never rewritten by the metadata
            policy.
        options: gRPC channel options.
        compression: gRPC compression mode.
        metadata_policy: Optional :class:`MetadataPolicy` (or a method-to-label
            mapping) constraining business metadata per real RPC method.
        channel: Optional prebuilt channel (real or a local fake channel). When
            provided, no network channel is created; the metadata policy wraps
            it at the RPC boundary. Useful for offline/fake-channel tests.
    """

    def __init__(
        self,
        target: Optional[str] = None,
        credentials: Optional[grpc.ChannelCredentials] = None,
        options=None,
        compression=None,
        *,
        metadata_policy: MetadataPolicyLike = None,
        channel: Optional[Any] = None,
    ):
        policy = MetadataPolicy.coerce(metadata_policy)
        if channel is None:
            channel = self.create_channel(target, credentials, options, compression)
        channel = self._apply_metadata_policy(channel, policy)
        self.metadata_policy = policy
        self.credentials = credentials
        self.channel = channel
        self.init_stubs(channel)

    def _apply_metadata_policy(self, channel: Any, policy: Optional[MetadataPolicy]) -> Any:
        if policy is None:
            return channel
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return policy.wrap_sync_channel(channel)
        return policy.wrap_async_channel(channel)

    def init_stubs(self, channel):
        SchemaServiceStub.__init__(self, channel)
        PermissionsServiceStub.__init__(self, channel)
        ExperimentalServiceStub.__init__(self, channel)
        WatchServiceStub.__init__(self, channel)

    def create_channel(self, target, credentials, options=None, compression=None):
        try:
            asyncio.get_running_loop()
            channelfn = grpc.aio.secure_channel
        except RuntimeError:
            channelfn = grpc.secure_channel

        return channelfn(target, credentials, options, compression)


class AsyncClient(Client):
    """
    v1 Authzed gRPC API client, for use with asyncio.
    """

    def __init__(
        self,
        target: Optional[str] = None,
        credentials: Optional[grpc.ChannelCredentials] = None,
        options=None,
        compression=None,
        *,
        metadata_policy: MetadataPolicyLike = None,
        channel: Optional[Any] = None,
    ):
        policy = MetadataPolicy.coerce(metadata_policy)
        if channel is None:
            channel = grpc.aio.secure_channel(target, credentials, options, compression)
        if policy is not None:
            channel = policy.wrap_async_channel(channel)
        self.metadata_policy = policy
        self.credentials = credentials
        self.channel = channel
        self.init_stubs(channel)


class SyncClient(Client):
    """
    v1 Authzed gRPC API client, running synchronously.
    """

    def __init__(
        self,
        target: Optional[str] = None,
        credentials: Optional[grpc.ChannelCredentials] = None,
        options=None,
        compression=None,
        *,
        metadata_policy: MetadataPolicyLike = None,
        channel: Optional[Any] = None,
    ):
        policy = MetadataPolicy.coerce(metadata_policy)
        if channel is None:
            channel = grpc.secure_channel(target, credentials, options, compression)
        if policy is not None:
            channel = policy.wrap_sync_channel(channel)
        self.metadata_policy = policy
        self.credentials = credentials
        self.channel = channel
        self.init_stubs(channel)


class TokenAuthorization(ClientInterceptor):
    def __init__(self, token: str):
        self._token = token

    def intercept(
        self,
        method: Callable,
        request_or_iterator: Any,
        call_details: grpc.ClientCallDetails,
    ):
        metadata: list[tuple[str, str | bytes]] = [("authorization", f"Bearer {self._token}")]
        if call_details.metadata is not None:
            metadata = [*metadata, *call_details.metadata]

        new_details = ClientCallDetails(
            call_details.method,
            call_details.timeout,
            metadata,
            call_details.credentials,
            call_details.wait_for_ready,
            call_details.compression,
        )

        return method(request_or_iterator, new_details)


class InsecureClient(Client):
    """
    An insecure client variant for non-TLS contexts.

    The default behavior of the python gRPC client is to restrict non-TLS
    calls to `localhost` only, which is frustrating in contexts like docker-compose,
    so we provide this as a convenience.
    """

    def __init__(
        self,
        target: str,
        token: str,
        options=None,
        compression=None,
        *,
        metadata_policy: MetadataPolicyLike = None,
    ):
        fake_credentials = grpc.local_channel_credentials()
        channel = self.create_channel(target, fake_credentials, options, compression)
        auth_interceptor = TokenAuthorization(token)

        insecure_channel = grpc.insecure_channel(target, options, compression)
        channel = grpc.intercept_channel(insecure_channel, auth_interceptor)

        policy = MetadataPolicy.coerce(metadata_policy)
        self.metadata_policy = policy
        if policy is not None:
            channel = policy.wrap_sync_channel(channel)
        self.channel = channel

        self.init_stubs(channel)


__all__ = [
    "Client",
    "AsyncClient",
    "SyncClient",
    "InsecureClient",
    "MetadataPolicy",
    "MetadataPolicyError",
    # Core
    "AlgebraicSubjectSet",
    "ContextualizedCaveat",
    "DirectSubjectSet",
    "ObjectReference",
    "PermissionRelationshipTree",
    "Relationship",
    "RelationshipUpdate",
    "SubjectReference",
    "ZedToken",
    # Error Reason
    "ErrorReason",
    # Permission Service
    "CheckBulkPermissionsPair",
    "CheckBulkPermissionsRequest",
    "CheckBulkPermissionsRequestItem",
    "CheckBulkPermissionsResponse",
    "CheckBulkPermissionsResponseItem",
    "CheckPermissionRequest",
    "CheckPermissionResponse",
    "Consistency",
    "Cursor",
    "DeleteRelationshipsRequest",
    "DeleteRelationshipsResponse",
    "ExpandPermissionTreeRequest",
    "ExpandPermissionTreeResponse",
    "InsecureClient",
    "LookupResourcesRequest",
    "LookupResourcesResponse",
    "LookupSubjectsRequest",
    "LookupSubjectsResponse",
    "Precondition",
    "ReadRelationshipsRequest",
    "ReadRelationshipsResponse",
    "RelationshipFilter",
    "SubjectFilter",
    "WriteRelationshipsRequest",
    "WriteRelationshipsResponse",
    # Schema Service
    "ComputablePermissionsRequest",
    "ComputablePermissionsResponse",
    "DependentRelationsRequest",
    "DependentRelationsResponse",
    "DiffSchemaRequest",
    "DiffSchemaResponse",
    "ReadSchemaRequest",
    "ReadSchemaResponse",
    "ReflectionCaveat",
    "ReflectionCaveatParameter",
    "ReflectionCaveatParameterTypeChange",
    "ReflectionDefinition",
    "ReflectionPermission",
    "ReflectionRelation",
    "ReflectionRelationReference",
    "ReflectionRelationSubjectTypeChange",
    "ReflectionSchemaFilter",
    "ReflectionSchemaDiff",
    "ReflectionTypeReference",
    "ReflectSchemaRequest",
    "ReflectSchemaResponse",
    "WriteSchemaRequest",
    "WriteSchemaResponse",
    # Watch Service
    "WatchRequest",
    "WatchResponse",
    # Experimental Service
    "BulkCheckPermissionRequest",
    "BulkCheckPermissionResponse",
    "BulkCheckPermissionPair",
    "BulkCheckPermissionRequestItem",
    "BulkCheckPermissionResponseItem",
    "BulkImportRelationshipsRequest",
    "BulkImportRelationshipsResponse",
    "BulkExportRelationshipsRequest",
    "BulkExportRelationshipsResponse",
]
