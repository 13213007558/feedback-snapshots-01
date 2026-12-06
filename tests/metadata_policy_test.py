"""
Offline fake-channel acceptance tests for per-RPC-method business metadata.

The scenario mirrors the task contract:

* a local fake channel (no network, no SpiceDB) backs the real generated stubs;
* ``CheckPermission`` and ``Watch`` are called with the SAME fictional label
  name but the client policy grants that label to only one of the methods;
* the metadata actually handed to the channel is checked for exact key/value
  order, repeated labels and ``-bin`` bytes;
* unary responses and streamed events flow back through the client;
* rejected calls raise :class:`MetadataPolicyError` and never reach the channel;
* after an async stream is exhausted the same client is reused and neither the
  previous request's labels nor the channel authentication change.
"""

import asyncio
from typing import Any, Optional

import grpc
import pytest
from grpc_interceptor import ClientCallDetails

from authzed.api.v1 import (
    AsyncClient,
    CheckPermissionRequest,
    CheckPermissionResponse,
    Client,
    MetadataPolicy,
    MetadataPolicyError,
    ObjectReference,
    SubjectReference,
    SyncClient,
    WatchRequest,
    WatchResponse,
    WriteSchemaRequest,
    WriteSchemaResponse,
)
from grpcutil import insecure_bearer_token_credentials

CHECK_PATH = "/authzed.api.v1.PermissionsService/CheckPermission"
WATCH_PATH = "/authzed.api.v1.WatchService/Watch"
WRITE_SCHEMA_PATH = "/authzed.api.v1.SchemaService/WriteSchema"

# Same fictional business label name used on both RPCs; the policy gives the two
# real methods different allowances for it.
SHARED_LABEL = "x-feedback-tag"
# "Public fields" that the more restricted streaming operation may forward.
PUBLIC_LABEL = "x-public-field"
AUTH_TOKEN = "feedback-task-token-57363"


def build_policy() -> MetadataPolicy:
    return MetadataPolicy(
        {
            CHECK_PATH: [SHARED_LABEL, PUBLIC_LABEL],
            # Watch is only allowed to forward the public label set; the shared
            # private label is rejected for this real method.
            WATCH_PATH: [PUBLIC_LABEL],
        }
    )


def make_check_request() -> CheckPermissionRequest:
    return CheckPermissionRequest(
        resource=ObjectReference(object_type="post", object_id="post-57363"),
        permission="view",
        subject=SubjectReference(object=ObjectReference(object_type="user", object_id="alice")),
    )


def make_watch_request() -> WatchRequest:
    return WatchRequest(optional_object_types=["post"])


class RecordedCall:
    def __init__(
        self,
        kind: str,
        method: str,
        request: Any,
        metadata: Optional[list[tuple[str, Any]]],
        call_kwargs: dict[str, Any],
    ):
        self.kind = kind
        self.method = method
        self.request = request
        self.metadata = metadata
        self.call_kwargs = call_kwargs


class RecordingSyncChannel:
    """Duck-typed synchronous grpc.Channel that records every dispatched call."""

    def __init__(self, unary_handlers: Optional[dict[str, Any]] = None):
        self.calls: list[RecordedCall] = []
        self._unary_handlers = unary_handlers or {}

    def calls_to(self, method: str) -> list[RecordedCall]:
        return [call for call in self.calls if call.method == method]

    def _record(
        self,
        kind: str,
        method: str,
        request: Any,
        metadata: Optional[list[tuple[str, Any]]],
        **call_kwargs: Any,
    ) -> RecordedCall:
        call = RecordedCall(
            kind,
            method,
            request,
            list(metadata) if metadata is not None else None,
            call_kwargs,
        )
        self.calls.append(call)
        return call

    def _unary_response(self, method: str, response_deserializer: Any) -> Any:
        handler = self._unary_handlers.get(method)
        if handler is not None:
            message = handler()
        elif method == CHECK_PATH:
            message = CheckPermissionResponse(
                permissionship=CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
            )
        else:
            message = CheckPermissionResponse()
        if response_deserializer is not None:
            return response_deserializer(message.SerializeToString())
        return message

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            self._record(
                "unary_unary",
                method,
                request,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )
            return self._unary_response(method, response_deserializer)

        return multi_callable

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            self._record(
                "unary_stream",
                method,
                request,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )
            events = [WatchResponse(is_checkpoint=True), WatchResponse(schema_updated=True)]

            def stream():
                for event in events:
                    if response_deserializer is not None:
                        yield response_deserializer(event.SerializeToString())
                    else:
                        yield event

            return stream()

        return multi_callable

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            requests = list(request_iterator)
            self._record(
                "stream_unary",
                method,
                requests,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )
            return WriteSchemaResponse()

        return multi_callable

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            requests = list(request_iterator)
            self._record(
                "stream_stream",
                method,
                requests,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )
            return iter([WatchResponse(is_checkpoint=True)])

        return multi_callable


class TokenAuthFakeChannel:
    """
    Channel adapter that applies the repository's real ``TokenAuthorization``
    interceptor around a recording fake, making channel-owned authentication
    observable in the metadata the fake receives.
    """

    def __init__(self, inner: RecordingSyncChannel, token: str):
        self._inner = inner
        from authzed.api.v1 import TokenAuthorization

        self._interceptor = TokenAuthorization(token)

    def _adapt(
        self,
        kind: str,
        method: str,
        serializer: Any,
        deserializer: Any,
        kwargs: dict[str, Any],
    ) -> Any:
        inner_factory = getattr(self._inner, kind)
        inner_multi_callable = inner_factory(
            method, request_serializer=serializer, response_deserializer=deserializer, **kwargs
        )

        def multi_callable(
            request_or_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            details = ClientCallDetails(
                method, timeout, metadata, credentials, wait_for_ready, compression
            )

            def continuation(request: Any, new_details: ClientCallDetails) -> Any:
                return inner_multi_callable(
                    request,
                    timeout=new_details.timeout,
                    metadata=list(new_details.metadata) if new_details.metadata else None,
                    credentials=new_details.credentials,
                    wait_for_ready=new_details.wait_for_ready,
                    compression=new_details.compression,
                )

            return self._interceptor.intercept(continuation, request_or_iterator, details)

        return multi_callable

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        return self._adapt("unary_unary", method, request_serializer, response_deserializer, kwargs)

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        return self._adapt(
            "unary_stream", method, request_serializer, response_deserializer, kwargs
        )

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        return self._adapt(
            "stream_unary", method, request_serializer, response_deserializer, kwargs
        )

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        return self._adapt(
            "stream_stream", method, request_serializer, response_deserializer, kwargs
        )


class RecordingAsyncChannel:
    """Duck-typed grpc.aio.Channel fake recording calls and streaming events."""

    def __init__(self) -> None:
        self.calls: list[RecordedCall] = []

    def calls_to(self, method: str) -> list[RecordedCall]:
        return [call for call in self.calls if call.method == method]

    def _record(
        self,
        kind: str,
        method: str,
        request: Any,
        metadata: Optional[list[tuple[str, Any]]],
        **call_kwargs: Any,
    ) -> RecordedCall:
        call = RecordedCall(
            kind,
            method,
            request,
            list(metadata) if metadata is not None else None,
            call_kwargs,
        )
        self.calls.append(call)
        return call

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        async def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            self._record(
                "unary_unary",
                method,
                request,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )
            message = CheckPermissionResponse(
                permissionship=CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
            )
            if response_deserializer is not None:
                return response_deserializer(message.SerializeToString())
            return message

        return multi_callable

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            self._record(
                "unary_stream",
                method,
                request,
                metadata,
                timeout=timeout,
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )

            async def event_stream():
                for event in (
                    WatchResponse(is_checkpoint=True),
                    WatchResponse(is_checkpoint=True),
                ):
                    if response_deserializer is not None:
                        yield response_deserializer(event.SerializeToString())
                    else:
                        yield event

            return event_stream()

        return multi_callable

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        async def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            requests = [request async for request in request_iterator]
            self._record("stream_unary", method, requests, metadata)
            return WriteSchemaResponse()

        return multi_callable

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            async def event_stream():
                requests = [request async for request in request_iterator]
                self._record("stream_stream", method, requests, metadata)
                yield WatchResponse(is_checkpoint=True)

            return event_stream()

        return multi_callable


class AsyncBearerAuthChannel:
    """Async channel adapter adding the channel-owned bearer credential."""

    def __init__(self, inner: RecordingAsyncChannel, token: str):
        self._inner = inner
        self._authorization = ("authorization", f"Bearer {token}")

    def _with_authorization(
        self, metadata: Optional[list[tuple[str, Any]]]
    ) -> list[tuple[str, Any]]:
        return [self._authorization, *(metadata or [])]

    def unary_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        inner = self._inner.unary_unary(method, request_serializer, response_deserializer, **kwargs)

        async def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            return await inner(
                request,
                timeout=timeout,
                metadata=self._with_authorization(metadata),
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )

        return multi_callable

    def unary_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        inner = self._inner.unary_stream(
            method, request_serializer, response_deserializer, **kwargs
        )

        def multi_callable(
            request: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            return inner(
                request,
                timeout=timeout,
                metadata=self._with_authorization(metadata),
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )

        return multi_callable

    def stream_unary(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        inner = self._inner.stream_unary(
            method, request_serializer, response_deserializer, **kwargs
        )

        async def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            return await inner(
                request_iterator,
                timeout=timeout,
                metadata=self._with_authorization(metadata),
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )

        return multi_callable

    def stream_stream(
        self,
        method: str,
        request_serializer: Any = None,
        response_deserializer: Any = None,
        **kwargs: Any,
    ) -> Any:
        inner = self._inner.stream_stream(
            method, request_serializer, response_deserializer, **kwargs
        )

        def multi_callable(
            request_iterator: Any,
            timeout: Optional[float] = None,
            metadata: Optional[list[tuple[str, Any]]] = None,
            credentials: Any = None,
            wait_for_ready: Optional[bool] = None,
            compression: Any = None,
        ) -> Any:
            return inner(
                request_iterator,
                timeout=timeout,
                metadata=self._with_authorization(metadata),
                credentials=credentials,
                wait_for_ready=wait_for_ready,
                compression=compression,
            )

        return multi_callable

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def test_sync_check_and_watch_same_label_different_allowances() -> None:
    credentials = insecure_bearer_token_credentials(AUTH_TOKEN)
    fake = RecordingSyncChannel()
    policy = build_policy()
    client = SyncClient(
        credentials=credentials,
        metadata_policy=policy,
        channel=fake,
    )
    # The channel's own authentication configuration is retained untouched.
    assert client.credentials is credentials
    assert client.metadata_policy is policy

    check_request = make_check_request()
    check_metadata = [
        (SHARED_LABEL, "check-value-1"),
        (SHARED_LABEL, "check-value-2"),
        (SHARED_LABEL + "-bin", b"\x00\x01\x02\xfe\xff"),
        (PUBLIC_LABEL, "public-check-value"),
    ]

    check_response = client.CheckPermission(check_request, metadata=check_metadata)

    assert isinstance(check_response, CheckPermissionResponse)
    assert check_response.permissionship == CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION

    check_calls = fake.calls_to(CHECK_PATH)
    assert len(check_calls) == 1
    check_call = check_calls[0]
    # The client's original request object reaches the channel unchanged.
    assert check_call.request is check_request
    # Repeated allowed labels keep order and the binary entry keeps bytes type.
    assert check_call.metadata == check_metadata
    assert [key for key, _ in check_call.metadata] == [
        SHARED_LABEL,
        SHARED_LABEL,
        SHARED_LABEL + "-bin",
        PUBLIC_LABEL,
    ]
    binary_value = check_call.metadata[2][1]
    assert isinstance(binary_value, bytes)
    assert binary_value == b"\x00\x01\x02\xfe\xff"

    # The same label name on Watch is outside Watch's smaller public-only set:
    # the call must be rejected recognizably BEFORE entering the channel.
    watch_request = make_watch_request()
    rejected_watch_metadata = [(SHARED_LABEL, "watch-shared-attempt")]
    with pytest.raises(MetadataPolicyError) as exc_info:
        client.Watch(watch_request, metadata=rejected_watch_metadata)

    error = exc_info.value
    assert isinstance(error, grpc.RpcError)
    assert error.method == WATCH_PATH
    assert error.metadata_key == SHARED_LABEL
    assert error.allowed_keys == (PUBLIC_LABEL,)
    assert error.code() is grpc.StatusCode.PERMISSION_DENIED
    assert SHARED_LABEL in str(error)

    # No Watch call (and no extra call at all) reached the fake channel.
    assert fake.calls_to(WATCH_PATH) == []
    assert len(fake.calls) == 1
    # The caller's metadata list was not mutated by the rejection path.
    assert rejected_watch_metadata == [(SHARED_LABEL, "watch-shared-attempt")]

    # A compliant Watch carrying only the public labels streams normally.
    watch_metadata = [
        (PUBLIC_LABEL, "watch-public-1"),
        (PUBLIC_LABEL, "watch-public-2"),
        (PUBLIC_LABEL + "-bin", b"watch-binary-bytes"),
    ]
    stream = client.Watch(watch_request, metadata=watch_metadata)
    events = list(stream)

    assert len(events) == 2
    assert all(isinstance(event, WatchResponse) for event in events)
    assert events[0].is_checkpoint is True
    assert events[1].schema_updated is True

    watch_calls = fake.calls_to(WATCH_PATH)
    assert len(watch_calls) == 1
    watch_call = watch_calls[0]
    assert watch_call.request is watch_request
    assert watch_call.metadata == watch_metadata
    assert [key for key, _ in watch_call.metadata] == [
        PUBLIC_LABEL,
        PUBLIC_LABEL,
        PUBLIC_LABEL + "-bin",
    ]
    assert isinstance(watch_call.metadata[2][1], bytes)
    assert watch_call.metadata[2][1] == b"watch-binary-bytes"
    # The rejected attempt never created a second Watch dispatch.
    assert len(fake.calls) == 2


def test_sync_policy_preserves_channel_authentication_and_reuse() -> None:
    fake = RecordingSyncChannel()
    auth_channel = TokenAuthFakeChannel(fake, AUTH_TOKEN)
    policy = MetadataPolicy({CHECK_PATH: [SHARED_LABEL]})
    client = SyncClient(metadata_policy=policy, channel=auth_channel)

    request = make_check_request()
    first_metadata = [(SHARED_LABEL, "first-1"), (SHARED_LABEL, "first-2")]
    response = client.CheckPermission(request, metadata=first_metadata)
    assert response.permissionship == CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION

    first_call = fake.calls_to(CHECK_PATH)[0]
    # Channel authentication (added by the repository auth interceptor) is the
    # first metadata entry and survives the policy boundary untouched.
    assert first_call.metadata[0] == ("authorization", f"Bearer {AUTH_TOKEN}")
    assert first_call.metadata[1:] == first_metadata

    # Reuse the client with a fresh metadata set: auth method is unchanged and
    # no value from the previous call lingers.
    second_metadata = [(SHARED_LABEL, "second-only")]
    client.CheckPermission(request, metadata=second_metadata)
    second_call = fake.calls_to(CHECK_PATH)[1]
    assert second_call.metadata[0] == ("authorization", f"Bearer {AUTH_TOKEN}")
    assert second_call.metadata[1:] == second_metadata
    first_values = {"first-1", "first-2"}
    assert all(value not in first_values for _, value in second_call.metadata[1:])
    assert client.channel._policy_channel is auth_channel


async def test_async_stream_reuse_isolation_and_auth_unchanged() -> None:
    raw_fake = RecordingAsyncChannel()
    auth_channel = AsyncBearerAuthChannel(raw_fake, AUTH_TOKEN)
    credentials = insecure_bearer_token_credentials(AUTH_TOKEN)
    policy = build_policy()
    client = AsyncClient(
        credentials=credentials,
        metadata_policy=policy,
        channel=auth_channel,
    )
    assert client.credentials is credentials
    assert client.metadata_policy is policy

    watch_request = make_watch_request()
    watch_metadata = [
        (PUBLIC_LABEL, "async-watch-one"),
        (PUBLIC_LABEL, "async-watch-two"),
        (PUBLIC_LABEL + "-bin", b"async-watch-bytes"),
    ]
    stream = client.Watch(watch_request, metadata=watch_metadata)
    events = [event async for event in stream]

    assert len(events) == 2
    assert all(isinstance(event, WatchResponse) for event in events)

    watch_calls = raw_fake.calls_to(WATCH_PATH)
    assert len(watch_calls) == 1
    watch_call = watch_calls[0]
    assert watch_call.request is watch_request
    assert watch_call.metadata == [
        ("authorization", f"Bearer {AUTH_TOKEN}"),
        *watch_metadata,
    ]
    assert isinstance(watch_call.metadata[-1][1], bytes)
    assert watch_call.metadata[-1][1] == b"async-watch-bytes"

    # The async stream has exited; reuse the same client for a new unary call
    # with its own shared label. Previous Watch labels must not leak.
    check_request = make_check_request()
    check_metadata = [(SHARED_LABEL, "after-stream-1"), (SHARED_LABEL, "after-stream-2")]
    check_response = await client.CheckPermission(check_request, metadata=check_metadata)
    assert check_response.permissionship == CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION

    check_calls = raw_fake.calls_to(CHECK_PATH)
    assert len(check_calls) == 1
    check_call = check_calls[0]
    assert check_call.request is check_request
    assert check_call.metadata == [
        ("authorization", f"Bearer {AUTH_TOKEN}"),
        *check_metadata,
    ]
    assert [key for key, _ in check_call.metadata] == [
        "authorization",
        SHARED_LABEL,
        SHARED_LABEL,
    ]
    check_string_values = [value for _, value in check_call.metadata if isinstance(value, str)]
    assert "async-watch-one" not in check_string_values
    assert "async-watch-two" not in check_string_values
    check_bytes_values = [value for _, value in check_call.metadata if isinstance(value, bytes)]
    assert b"async-watch-bytes" not in check_bytes_values

    # The default channel authentication is the same configuration on both calls.
    assert watch_call.metadata[0] == check_call.metadata[0]
    assert client.channel._policy_channel is auth_channel


async def test_async_rejection_is_recognizable_and_never_dispatches() -> None:
    fake = RecordingAsyncChannel()
    client = AsyncClient(metadata_policy=build_policy(), channel=fake)

    with pytest.raises(MetadataPolicyError) as unary_exc:
        await client.CheckPermission(
            make_check_request(), metadata=[("x-unlisted-secret", "deny-me")]
        )
    assert unary_exc.value.method == CHECK_PATH
    assert unary_exc.value.metadata_key == "x-unlisted-secret"
    assert fake.calls == []

    with pytest.raises(MetadataPolicyError) as stream_exc:
        client.Watch(make_watch_request(), metadata=[(SHARED_LABEL, "deny-watch")])
    assert stream_exc.value.method == WATCH_PATH
    assert stream_exc.value.metadata_key == SHARED_LABEL
    assert fake.calls == []


def test_policy_accepts_all_real_method_identity_styles() -> None:
    fake = RecordingSyncChannel()
    # Bare RPC name declaration matches the full wire path.
    client = SyncClient(
        metadata_policy=MetadataPolicy({"CheckPermission": [SHARED_LABEL]}),
        channel=fake,
    )
    response = client.CheckPermission(
        make_check_request(),
        metadata=[(SHARED_LABEL, "bare"), (SHARED_LABEL + "-bin", b"\x09")],
    )
    assert response.permissionship == CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
    assert fake.calls_to(CHECK_PATH)[0].metadata == [
        (SHARED_LABEL, "bare"),
        (SHARED_LABEL + "-bin", b"\x09"),
    ]

    short_fake = RecordingSyncChannel()
    short_client = SyncClient(
        metadata_policy={"PermissionsService/CheckPermission": ["x-short-name"]},
        channel=short_fake,
    )
    short_client.CheckPermission(make_check_request(), metadata=[("X-Short-Name", "case")])
    # Matching is case-insensitive; the raw key casing is forwarded unchanged.
    assert short_fake.calls_to(CHECK_PATH)[0].metadata == [("X-Short-Name", "case")]


def test_unconfigured_methods_and_missing_policy_pass_metadata_through() -> None:
    fake = RecordingSyncChannel(unary_handlers={WRITE_SCHEMA_PATH: lambda: WriteSchemaResponse()})
    # Only Watch is governed; every other real method keeps existing behavior.
    client = SyncClient(
        metadata_policy=MetadataPolicy({WATCH_PATH: [PUBLIC_LABEL]}),
        channel=fake,
    )
    response = client.WriteSchema(
        WriteSchemaRequest(schema="definition user {}"),
        metadata=[("x-anything", "still-forwarded"), ("authorization", "Bearer channel")],
    )
    assert isinstance(response, WriteSchemaResponse)
    write_call = fake.calls_to(WRITE_SCHEMA_PATH)[0]
    assert write_call.metadata == [
        ("x-anything", "still-forwarded"),
        ("authorization", "Bearer channel"),
    ]

    plain_fake = RecordingSyncChannel()
    plain_client = SyncClient(channel=plain_fake)
    assert plain_client.metadata_policy is None
    plain_client.CheckPermission(
        make_check_request(), metadata=[("x-custom", "1"), ("x-custom", "2")]
    )
    assert plain_fake.calls_to(CHECK_PATH)[0].metadata == [
        ("x-custom", "1"),
        ("x-custom", "2"),
    ]


def test_autodetect_client_sync_applies_policy_over_fake() -> None:
    fake = RecordingSyncChannel()
    client = Client(
        metadata_policy=MetadataPolicy({CHECK_PATH: [SHARED_LABEL]}),
        channel=fake,
    )
    client.CheckPermission(make_check_request(), metadata=[(SHARED_LABEL, "auto-sync")])
    assert fake.calls_to(CHECK_PATH)[0].metadata == [(SHARED_LABEL, "auto-sync")]


async def test_autodetect_client_async_applies_policy_over_fake() -> None:
    fake = RecordingAsyncChannel()
    client = Client(
        metadata_policy=MetadataPolicy({WATCH_PATH: [PUBLIC_LABEL]}),
        channel=fake,
    )
    stream = client.Watch(make_watch_request(), metadata=[(PUBLIC_LABEL, "auto-async")])
    events = [event async for event in stream]
    assert len(events) == 2
    assert fake.calls_to(WATCH_PATH)[0].metadata == [(PUBLIC_LABEL, "auto-async")]


def test_real_sync_channel_construction_keeps_credentials_and_rejects_early() -> None:
    credentials = insecure_bearer_token_credentials(AUTH_TOKEN)
    client = SyncClient(
        "127.0.0.1:1",
        credentials,
        metadata_policy=build_policy(),
    )
    try:
        assert client.credentials is credentials
        with pytest.raises(MetadataPolicyError):
            client.CheckPermission(make_check_request(), metadata=[("x-bad-label", "no")])
    finally:
        client.channel._policy_channel.close()


async def test_real_async_channel_construction_keeps_credentials_and_rejects_early() -> None:
    credentials = insecure_bearer_token_credentials(AUTH_TOKEN)
    client = AsyncClient(
        "127.0.0.1:1",
        credentials,
        metadata_policy=build_policy(),
    )
    try:
        assert client.credentials is credentials
        with pytest.raises(MetadataPolicyError):
            await client.CheckPermission(make_check_request(), metadata=[("x-bad-label", "no")])
    finally:
        await client.channel._policy_channel.close()


if __name__ == "__main__":
    # Minimal standalone runner for environments without pytest/pytest-asyncio.
    import traceback

    failures = 0
    for name, obj in sorted(globals().items()):
        if not name.startswith("test_") or not callable(obj):
            continue
        try:
            if asyncio.iscoroutinefunction(obj):
                asyncio.run(obj())
            else:
                obj()
            print(f"PASS {name}")
        except Exception:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}")
            traceback.print_exc()
    if failures:
        raise SystemExit(f"{failures} test(s) failed")
    print("all standalone checks passed")
