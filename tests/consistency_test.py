"""Tests for the optional read-your-writes helpers.

The generated ``PermissionsServiceStub`` is used unchanged. It talks to an
in-memory channel double instead of a socket, so no network traffic occurs while
every request and response still goes through the generated gRPC serializers
and deserializers. The double records exactly what was sent.
"""

import asyncio
import threading

import pytest

from authzed.api.v1 import (
    AsyncClient,
    CheckPermissionRequest,
    CheckPermissionResponse,
    Consistency,
    DeleteRelationshipsResponse,
    MissingWriteTokenError,
    ObjectReference,
    Relationship,
    RelationshipUpdate,
    SubjectReference,
    SyncClient,
    WriteReceipt,
    WriteRelationshipsRequest,
    WriteRelationshipsResponse,
    ZedToken,
    strict_consistency,
    write_receipt,
)

HAS = CheckPermissionResponse.PERMISSIONSHIP_HAS_PERMISSION
NO = CheckPermissionResponse.PERMISSIONSHIP_NO_PERMISSION
CONDITIONAL = CheckPermissionResponse.PERMISSIONSHIP_CONDITIONAL_PERMISSION


class _UnaryUnaryCallable:
    def __init__(self, channel, method, request_serializer, response_deserializer):
        self._channel = channel
        self._method = method
        self._request_serializer = request_serializer
        self._response_deserializer = response_deserializer

    async def __call__(self, request, timeout=None, metadata=None, credentials=None, **kwargs):
        # Match the generated stub: request -> wire bytes -> request, and
        # handler response -> wire bytes -> response.
        wire_request = self._request_serializer(request)
        decoded_request = type(request).FromString(wire_request)
        self._channel.record(self._method, decoded_request)
        response = await self._channel.dispatch(self._method, decoded_request)
        return self._response_deserializer(response.SerializeToString())


class _SyncUnaryUnaryCallable(_UnaryUnaryCallable):
    def __call__(self, request, timeout=None, metadata=None, credentials=None, **kwargs):
        wire_request = self._request_serializer(request)
        decoded_request = type(request).FromString(wire_request)
        self._channel.record(self._method, decoded_request)
        response = self._channel.dispatch(self._method, decoded_request)
        return self._response_deserializer(response.SerializeToString())

    def with_call(self, request, *args, **kwargs):
        return self.__call__(request, *args, **kwargs), object()

    def future(self, request, *args, **kwargs):
        raise NotImplementedError


class _UnaryStreamCallable:
    def __init__(self, channel, method, request_serializer, response_deserializer):
        self._channel = channel
        self._method = method
        self._request_serializer = request_serializer

    def __call__(self, request, *args, **kwargs):
        wire_request = self._request_serializer(request)
        self._channel.record(self._method, type(request).FromString(wire_request))

        async def empty_stream():
            if False:  # pragma: no cover - marks this as an async generator
                yield None

        return empty_stream()


class _SyncUnaryStreamCallable(_UnaryStreamCallable):
    def __call__(self, request, *args, **kwargs):
        wire_request = self._request_serializer(request)
        self._channel.record(self._method, type(request).FromString(wire_request))
        return iter(())


class _StreamUnaryCallable:
    def __init__(self, channel, method):
        self._channel = channel
        self._method = method

    async def __call__(self, request_iterator, *args, **kwargs):
        requests = list(request_iterator)
        self._channel.record(self._method, requests)
        return await self._channel.dispatch(self._method, requests[-1] if requests else None)


class _SyncStreamUnaryCallable(_StreamUnaryCallable):
    def __call__(self, request_iterator, *args, **kwargs):
        requests = list(request_iterator)
        self._channel.record(self._method, requests)
        return self._channel.dispatch(self._method, requests[-1] if requests else None)


class _StreamStreamCallable:
    def __init__(self, channel, method):
        self._channel = channel
        self._method = method

    def __call__(self, request_iterator, *args, **kwargs):
        self._channel.record(self._method, list(request_iterator))
        return iter(())


class FakeChannel:
    """The subset of grpc's channel interface used by the generated stub."""

    def __init__(self, handlers):
        self._handlers = handlers
        self.calls = []
        self.write_completion_order = []

    def record(self, method, request):
        self.calls.append((method.rsplit("/", 1)[-1], request))

    def dispatch(self, method, request):
        name = method.rsplit("/", 1)[-1]
        response = self._handlers[name](request)
        if name == "WriteRelationships":
            self.write_completion_order.append(request.updates[0].relationship.resource.object_id)
        return response

    async def adispatch(self, method, request):
        name = method.rsplit("/", 1)[-1]
        return self._handlers[name](request)

    def calls_to(self, method):
        return [request for name, request in self.calls if name == method]

    def unary_unary(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _UnaryUnaryCallable(self, method, request_serializer, response_deserializer)

    def unary_stream(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _UnaryStreamCallable(self, method, request_serializer, response_deserializer)

    def stream_unary(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _StreamUnaryCallable(self, method)

    def stream_stream(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _StreamStreamCallable(self, method)


class AsyncFakeChannel(FakeChannel):
    async def dispatch(self, method, request):
        name = method.rsplit("/", 1)[-1]
        response = await self._handlers[name](request)
        if name == "WriteRelationships":
            self.write_completion_order.append(request.updates[0].relationship.resource.object_id)
        return response


class SyncFakeChannel(FakeChannel):
    def unary_unary(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _SyncUnaryUnaryCallable(self, method, request_serializer, response_deserializer)

    def unary_stream(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _SyncUnaryStreamCallable(self, method, request_serializer, response_deserializer)

    def stream_unary(self, method, request_serializer=None, response_deserializer=None, **kwargs):
        return _SyncStreamUnaryCallable(self, method)


def _make_async_client(channel) -> AsyncClient:
    client = AsyncClient.__new__(AsyncClient)
    client.init_stubs(channel)
    return client


def _make_sync_client(channel) -> SyncClient:
    client = SyncClient.__new__(SyncClient)
    client.init_stubs(channel)
    return client


def _write_request(resource_id: str) -> WriteRelationshipsRequest:
    return WriteRelationshipsRequest(
        updates=[
            RelationshipUpdate(
                operation=RelationshipUpdate.Operation.OPERATION_CREATE,
                relationship=Relationship(
                    resource=ObjectReference(object_type="report", object_id=resource_id),
                    relation="reader",
                    subject=SubjectReference(
                        object=ObjectReference(object_type="user", object_id="emilia")
                    ),
                ),
            )
        ]
    )


def _check_request(resource_id: str, **kwargs) -> CheckPermissionRequest:
    return CheckPermissionRequest(
        resource=ObjectReference(object_type="report", object_id=resource_id),
        permission="read",
        subject=SubjectReference(object=ObjectReference(object_type="user", object_id="emilia")),
        **kwargs,
    )


def _sent_requirement(consistency: Consistency):
    return consistency.WhichOneof("requirement")


def _sent_token(consistency: Consistency, which: str = "at_least_as_fresh"):
    if not consistency.HasField(which):
        return None
    return getattr(consistency, which).token


async def test_parallel_writes_pair_receipts_with_their_own_revision():
    a_released = False

    async def write_relationships(request):
        nonlocal a_released
        resource_id = request.updates[0].relationship.resource.object_id
        if resource_id == "report-a":
            # A completes only after B has already been answered.
            while not a_released:
                await asyncio.sleep(0)
            return WriteRelationshipsResponse(written_at=ZedToken(token="rev-a"))
        assert resource_id == "report-b"
        a_released = True
        return WriteRelationshipsResponse(written_at=ZedToken(token="rev-b"))

    channel = AsyncFakeChannel({"WriteRelationships": write_relationships})
    client = _make_async_client(channel)

    response_a, response_b = await asyncio.gather(
        client.WriteRelationships(_write_request("report-a")),
        client.WriteRelationships(_write_request("report-b")),
    )

    # The second write's response was produced first.
    assert channel.write_completion_order == ["report-b", "report-a"]

    receipt_a = write_receipt(response_a)
    receipt_b = write_receipt(response_b)
    assert receipt_a.revision == "rev-a"
    assert receipt_b.revision == "rev-b"

    sent = channel.calls_to("WriteRelationships")
    assert sent[0].updates[0].relationship.resource.object_id == "report-a"
    assert sent[1].updates[0].relationship.resource.object_id == "report-b"


async def test_interleaved_strict_and_normal_reads_send_the_right_revision():
    async def write_relationships(request):
        resource_id = request.updates[0].relationship.resource.object_id
        return WriteRelationshipsResponse(written_at=ZedToken(token=f"rev-{resource_id[-1]}"))

    async def check_permission(request):
        resource_id = request.resource.object_id
        requirement = request.consistency.WhichOneof("requirement")
        if requirement == "at_least_as_fresh":
            token = request.consistency.at_least_as_fresh.token
            # Tie the business answer to the revision that was actually sent.
            if token == "rev-a" and resource_id == "report-a":
                return CheckPermissionResponse(permissionship=HAS)
            if token == "rev-b" and resource_id == "report-b":
                return CheckPermissionResponse(permissionship=NO)
            return CheckPermissionResponse(permissionship=CONDITIONAL)
        return CheckPermissionResponse(permissionship=NO)

    channel = AsyncFakeChannel(
        {
            "WriteRelationships": write_relationships,
            "CheckPermission": check_permission,
        }
    )
    client = _make_async_client(channel)

    response_a = await client.WriteRelationships(_write_request("report-a"))
    response_b = await client.WriteRelationships(_write_request("report-b"))
    receipt_a = WriteReceipt.from_response(response_a)
    receipt_b = WriteReceipt.from_response(response_b)

    normal_a = _check_request("report-a")
    normal_b = _check_request("report-b")

    strict_a = await client.CheckPermission(receipt_a.strict_request(normal_a))
    ordinary_b = await client.CheckPermission(normal_b)
    strict_b = await client.CheckPermission(receipt_b.strict_request(normal_b))
    ordinary_a = await client.CheckPermission(
        _check_request("report-a", consistency=Consistency(minimize_latency=True))
    )

    assert strict_a.permissionship == HAS
    assert ordinary_b.permissionship == NO
    assert strict_b.permissionship == NO
    assert ordinary_a.permissionship == NO

    sent = channel.calls_to("CheckPermission")
    assert [request.resource.object_id for request in sent] == [
        "report-a",
        "report-b",
        "report-b",
        "report-a",
    ]

    # Strict readers carry their own write's revision ...
    assert _sent_requirement(sent[0].consistency) == "at_least_as_fresh"
    assert _sent_token(sent[0].consistency) == "rev-a"
    assert _sent_requirement(sent[2].consistency) == "at_least_as_fresh"
    assert _sent_token(sent[2].consistency) == "rev-b"

    # ... while normal readers keep their existing policy untouched.
    assert _sent_requirement(sent[1].consistency) is None
    assert _sent_requirement(sent[3].consistency) == "minimize_latency"

    # Building strict requests did not mutate the reusable normal requests.
    assert _sent_requirement(normal_a.consistency) is None
    assert _sent_requirement(normal_b.consistency) is None


async def test_missing_revision_is_rejected_before_a_strict_read_is_sent():
    async def write_relationships(_request):
        # A successful write whose response has no revision at all.
        return WriteRelationshipsResponse()

    async def check_permission(_request):
        return CheckPermissionResponse(permissionship=NO)

    channel = AsyncFakeChannel(
        {
            "WriteRelationships": write_relationships,
            "CheckPermission": check_permission,
        }
    )
    client = _make_async_client(channel)

    response = await client.WriteRelationships(_write_request("report-c"))
    receipt = WriteReceipt.from_response(response)
    assert not receipt.has_token
    assert receipt.revision is None

    normal = _check_request("report-c")
    normal_response = await client.CheckPermission(normal)
    assert normal_response.permissionship == NO
    assert len(channel.calls_to("CheckPermission")) == 1
    assert _sent_requirement(channel.calls_to("CheckPermission")[0].consistency) is None

    with pytest.raises(MissingWriteTokenError) as exc_info:
        receipt.strict_request(normal)
    assert "written_at" in str(exc_info.value)
    assert "strict read cannot be built" in str(exc_info.value)
    # Failure is local and visible; no strict read was sent.
    assert len(channel.calls_to("CheckPermission")) == 1


async def test_strict_consistency_supports_exact_snapshot():
    response = WriteRelationshipsResponse(written_at=ZedToken(token="rev-42"))

    at_least_as_fresh = strict_consistency(response)
    assert _sent_requirement(at_least_as_fresh) == "at_least_as_fresh"
    assert _sent_token(at_least_as_fresh) == "rev-42"

    exact = WriteReceipt.from_response(response).strict_consistency(strictness="at_exact_snapshot")
    assert _sent_requirement(exact) == "at_exact_snapshot"
    assert _sent_token(exact, "at_exact_snapshot") == "rev-42"

    request = _check_request("report-42")
    strict_request = WriteReceipt.from_response(response).strict_request(
        request, strictness="at_exact_snapshot"
    )
    assert strict_request.consistency.WhichOneof("requirement") == "at_exact_snapshot"
    assert strict_request.consistency.at_exact_snapshot.token == "rev-42"
    assert _sent_requirement(request.consistency) is None


async def test_empty_revision_is_missing_and_deletes_use_deleted_at():
    empty_written_at = WriteRelationshipsResponse(written_at=ZedToken(token=""))
    receipt = WriteReceipt.from_response(empty_written_at)
    assert not receipt.has_token
    assert receipt.revision is None
    with pytest.raises(MissingWriteTokenError):
        receipt.strict_consistency()

    delete_response = DeleteRelationshipsResponse(
        deleted_at=ZedToken(token="rev-del"),
        relationships_deleted_count=1,
    )
    delete_receipt = WriteReceipt.from_response(delete_response, field_name="deleted_at")
    assert delete_receipt.revision == "rev-del"
    assert _sent_token(delete_receipt.strict_consistency()) == "rev-del"


def test_thread_handoff_keeps_each_writes_own_revision():
    b_completed = threading.Event()

    def write_relationships(request):
        resource_id = request.updates[0].relationship.resource.object_id
        if resource_id == "report-a":
            # A's response waits until B has already completed.
            assert b_completed.wait(timeout=5)
            return WriteRelationshipsResponse(written_at=ZedToken(token="rev-a"))
        assert resource_id == "report-b"
        response = WriteRelationshipsResponse(written_at=ZedToken(token="rev-b"))
        b_completed.set()
        return response

    def check_permission(request):
        token = _sent_token(request.consistency)
        resource_id = request.resource.object_id
        if token == "rev-a" and resource_id == "report-a":
            return CheckPermissionResponse(permissionship=HAS)
        if token == "rev-b" and resource_id == "report-b":
            return CheckPermissionResponse(permissionship=NO)
        return CheckPermissionResponse(permissionship=CONDITIONAL)

    channel = SyncFakeChannel(
        {
            "WriteRelationships": write_relationships,
            "CheckPermission": check_permission,
        }
    )
    client = _make_sync_client(channel)

    receipts = {}

    def writer(resource_id):
        response = client.WriteRelationships(_write_request(resource_id))
        receipts[resource_id] = WriteReceipt.from_response(response)

    writers = [
        threading.Thread(target=writer, args=(resource_id,))
        for resource_id in ("report-a", "report-b")
    ]
    for thread in writers:
        thread.start()
    for thread in writers:
        thread.join(timeout=10)
        assert not thread.is_alive()

    assert channel.write_completion_order == ["report-b", "report-a"]
    assert receipts["report-a"].revision == "rev-a"
    assert receipts["report-b"].revision == "rev-b"

    # Another worker thread reads using the receipt for its own write.
    results = {}

    def reader(resource_id, receipt):
        results[resource_id] = client.CheckPermission(
            receipt.strict_request(_check_request(resource_id))
        )

    readers = [
        threading.Thread(target=reader, args=("report-a", receipts["report-a"])),
        threading.Thread(target=reader, args=("report-a", receipts["report-a"])),
    ]
    for thread in readers:
        thread.start()
    for thread in readers:
        thread.join(timeout=10)
        assert not thread.is_alive()

    assert all(result.permissionship == HAS for result in results.values())

    sent = channel.calls_to("CheckPermission")
    assert len(sent) == 2
    for request in sent:
        assert _sent_requirement(request.consistency) == "at_least_as_fresh"
        assert _sent_token(request.consistency) == "rev-a"
        assert request.resource.object_id == "report-a"
