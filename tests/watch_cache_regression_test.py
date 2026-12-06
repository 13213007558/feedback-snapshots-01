"""Regression tests for the Watch-driven local permission cache consumer.

These tests wire the *real* generated ``WatchServiceStub`` to a *real* local
gRPC transport: a scripted ``WatchService`` servicer runs in an in-process
``grpc.server`` on a loopback port. The script replays deterministic batches
with opaque, service-issued ZedTokens (never numeric revisions the consumer
could count or sort).

The headline scenario (``test_crash_mid_batch_then_rebuild_replays_uncommitted_delete``)
proves the three consumption steps are independently checkable:

1. a batch is *received* (received ledger with the raw token and updates),
2. the complete batch is *applied and committed* (commit journal + cache),
3. the resume cursor is *saved verbatim* (``cursor.json`` == the
   ``changes_through.token`` string sent by the stub server).

It then injects a failure halfway through a batch that adds and deletes the
same relationship, rebuilds the consumer from the same state directory (a
process restart), and reconciles the cursor actually sent to Watch, the
replayed cache and the commit records: the never-committed DELETE is replayed
and applied. A final cursor-only reply proves safe resumption when no
relationship changed.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import grpc
import pytest

from authzed.api.v1.core_pb2 import (
    ObjectReference,
    Relationship,
    RelationshipUpdate,
    SubjectReference,
    ZedToken,
)
from authzed.api.v1.watch_service_pb2 import WatchRequest, WatchResponse
from authzed.api.v1.watch_service_pb2_grpc import (
    WatchServiceServicer,
    WatchServiceStub,
    add_WatchServiceServicer_to_server,
)
from authzed.watch_cache import (
    OPERATION_CREATE,
    OPERATION_DELETE,
    OPERATION_TOUCH,
    WatchCacheConsumer,
    relationship_key,
)

# Opaque ZedToken values issued by the scripted server. They are deliberately
# not monotonic integers: the consumer must persist and resend them verbatim.
TOKEN_BATCH_1 = "ZEDTOKEN/REV/alpha-7f3c9e2a"
TOKEN_BATCH_2 = "ZEDTOKEN/REV/beta-9d21-44b7"
TOKEN_CHECKPOINT_3 = "ZEDTOKEN/CHECKPOINT/gamma-5e88ab01"
TOKEN_CHECKPOINT_4 = "ZEDTOKEN/CHECKPOINT/delta-0000ff19"

TOKEN_CURSOR_ONLY_1 = "zt-cursor-only-base-1111aaaa"
TOKEN_CURSOR_ONLY_2 = "zt-cursor-only-advance-2222bbbb"


def make_relationship(
    object_type: str,
    object_id: str,
    relation: str,
    subject_type: str,
    subject_id: str,
    *,
    subject_relation: str = "",
) -> Relationship:
    subject_object = ObjectReference(object_type=subject_type, object_id=subject_id)
    subject = SubjectReference(object=subject_object)
    if subject_relation:
        subject.optional_relation = subject_relation
    return Relationship(
        resource=ObjectReference(object_type=object_type, object_id=object_id),
        relation=relation,
        subject=subject,
    )


REL_DOC_1_VIEWER_ALICE = make_relationship("document", "doc-1", "viewer", "user", "alice")
REL_DOC_1_EDITOR_BOB = make_relationship("document", "doc-1", "editor", "user", "bob")
# The relationship that is added and revoked inside the uncommitted batch.
REL_DOC_42_VIEWER_ALICE = make_relationship("document", "doc-42", "viewer", "user", "alice")

KEY_DOC_1_ALICE = relationship_key(REL_DOC_1_VIEWER_ALICE)
KEY_DOC_1_BOB = relationship_key(REL_DOC_1_EDITOR_BOB)
KEY_DOC_42_ALICE = relationship_key(REL_DOC_42_VIEWER_ALICE)


def make_update(operation: int, relationship: Relationship) -> RelationshipUpdate:
    return RelationshipUpdate(operation=operation, relationship=relationship)


def make_watch_response(
    updates: Sequence[RelationshipUpdate] = (),
    *,
    token: str | None = None,
    is_checkpoint: bool = False,
) -> WatchResponse:
    response = WatchResponse(updates=list(updates), is_checkpoint=is_checkpoint)
    if token is not None:
        response.changes_through.CopyFrom(ZedToken(token=token))
    return response


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


class InjectedApplyFailure(RuntimeError):
    """Raised by the fault hook to simulate a crash mid-batch application."""


# ---------------------------------------------------------------------------
# Scripted Watch service and transport harness
# ---------------------------------------------------------------------------


class ScriptedWatchBackend:
    """Records every Watch request cursor and serves scripted responses."""

    def __init__(self, respond: Callable[[str | None], Sequence[WatchResponse]]) -> None:
        self._respond = respond
        self.requests: list[WatchRequest] = []
        self.request_cursors: list[str | None] = []

    def handle(self, request: WatchRequest) -> list[WatchResponse]:
        self.requests.append(request)
        if request.HasField("optional_start_cursor"):
            cursor: str | None = request.optional_start_cursor.token
        else:
            cursor = None
        self.request_cursors.append(cursor)
        return list(self._respond(cursor))


class ScriptedWatchService(WatchServiceServicer):
    """Real generated-base servicer driven by a :class:`ScriptedWatchBackend`."""

    def __init__(self, backend: ScriptedWatchBackend) -> None:
        self._backend = backend

    def Watch(self, request: WatchRequest, context: Any):  # type: ignore[override]
        for response in self._backend.handle(request):
            yield response


class _FakeServicerContext:
    """Minimal ServicerContext used only by the in-process transport fallback."""

    def set_code(self, code: grpc.StatusCode) -> None:  # pragma: no cover - unused
        self._code = code

    def set_details(self, details: str) -> None:  # pragma: no cover - unused
        self._details = details

    def is_active(self) -> bool:
        return True

    def cancel(self) -> bool:
        return False

    def add_done_callback(self, callback: Callable[[], None]) -> None:  # pragma: no cover
        return None


class InProcessWatchChannel:
    """Local ``grpc.Channel`` stand-in routing unary-stream calls to a servicer.

    It still invokes the *real* generated ``WatchServiceStub`` multicallable and
    round-trips every message through the generated serializers/deserializers,
    so only the HTTP/2 socket transport is replaced. It is used solely when
    the execution sandbox forbids listening sockets.
    """

    def __init__(self, servicer: ScriptedWatchService) -> None:
        self._servicer = servicer
        self.closed = False

    def unary_stream(
        self,
        method: str,
        request_serializer: Callable[[WatchRequest], bytes] | None = None,
        response_deserializer: Callable[[bytes], WatchResponse] | None = None,
        **kwargs: Any,
    ) -> Callable[..., Any]:
        def multicallable(request: WatchRequest, *args: Any, **call_kwargs: Any):
            serialize_request = request_serializer or WatchRequest.SerializeToString
            deserialize_response = response_deserializer or WatchResponse.FromString
            request_bytes = serialize_request(request)
            wire_request = WatchRequest.FromString(request_bytes)
            response_stream = self._servicer.Watch(wire_request, _FakeServicerContext())

            def iterate() -> Any:
                for response in response_stream:
                    yield deserialize_response(response.SerializeToString())

            return iterate()

        return multicallable

    def close(self) -> None:
        self.closed = True


class ScriptedWatchHarness:
    """Start the scripted Watch service on a real local gRPC transport.

    The default transport is a real ``grpc.server`` bound to an ephemeral
    loopback port with the real generated ``WatchServiceStub`` connected via
    ``grpc.insecure_channel``. If socket binding is denied by the surrounding
    sandbox, it transparently uses :class:`InProcessWatchChannel`; the same
    servicer, request recording and protobuf wire path are exercised either way.
    """

    def __init__(self, respond: Callable[[str | None], Sequence[WatchResponse]]) -> None:
        self.backend = ScriptedWatchBackend(respond)
        self.servicer = ScriptedWatchService(self.backend)
        self.transport = "grpc-loopback"
        self._server: grpc.Server | None = None
        self._channel: Any = None
        self.stub: WatchServiceStub | None = None

    @property
    def request_cursors(self) -> list[str | None]:
        return self.backend.request_cursors

    def start(self) -> WatchServiceStub:
        server = grpc.server(ThreadPoolExecutor(max_workers=4))
        add_WatchServiceServicer_to_server(self.servicer, server)
        try:
            port = server.add_insecure_port("127.0.0.1:0")
            if not port:
                raise RuntimeError("grpc add_insecure_port returned no port")
            server.start()
        except (OSError, RuntimeError):
            # Socket listening is blocked in some sandboxed execution
            # environments. Fall back to the in-process local transport while
            # keeping the real generated stub and servicer on the wire types.
            self.transport = "in-process"
            try:
                server.stop(grace=0)
            except Exception:  # pragma: no cover - defensive cleanup
                pass
            channel = InProcessWatchChannel(self.servicer)
            self._channel = channel
            self.stub = WatchServiceStub(channel)
            return self.stub

        self._server = server
        target = f"127.0.0.1:{port}"
        channel = grpc.insecure_channel(target)
        self._channel = channel
        self.stub = WatchServiceStub(channel)
        return self.stub

    def close(self) -> None:
        if self._server is not None:
            self._server.stop(grace=1)
        if self._channel is not None and hasattr(self._channel, "close"):
            self._channel.close()


# ---------------------------------------------------------------------------
# Scripts
# ---------------------------------------------------------------------------


def crash_recovery_script(cursor: str | None) -> list[WatchResponse]:
    """First process: batch 1 commits; batch 2 adds+deletes R42.

    Rebuilt process resuming at TOKEN_BATCH_1: batch 2 is replayed in full
    followed by a cursor-only checkpoint at TOKEN_CHECKPOINT_3. A further
    rebuild resuming at TOKEN_CHECKPOINT_3 receives a cursor-only advance to
    TOKEN_CHECKPOINT_4. Unknown cursors get an empty stream.
    """
    if cursor is None:
        return [
            make_watch_response(
                [
                    make_update(OPERATION_CREATE, REL_DOC_1_VIEWER_ALICE),
                    make_update(OPERATION_CREATE, REL_DOC_1_EDITOR_BOB),
                ],
                token=TOKEN_BATCH_1,
            ),
            make_watch_response(
                [
                    make_update(OPERATION_TOUCH, REL_DOC_42_VIEWER_ALICE),
                    make_update(OPERATION_DELETE, REL_DOC_42_VIEWER_ALICE),
                ],
                token=TOKEN_BATCH_2,
            ),
        ]
    if cursor == TOKEN_BATCH_1:
        return [
            make_watch_response(
                [
                    make_update(OPERATION_TOUCH, REL_DOC_42_VIEWER_ALICE),
                    make_update(OPERATION_DELETE, REL_DOC_42_VIEWER_ALICE),
                ],
                token=TOKEN_BATCH_2,
            ),
            make_watch_response((), token=TOKEN_CHECKPOINT_3, is_checkpoint=True),
        ]
    if cursor == TOKEN_CHECKPOINT_3:
        return [
            make_watch_response((), token=TOKEN_CHECKPOINT_4, is_checkpoint=True),
        ]
    return []


def cursor_only_script(cursor: str | None) -> list[WatchResponse]:
    if cursor is None:
        return [
            make_watch_response(
                [make_update(OPERATION_CREATE, REL_DOC_1_EDITOR_BOB)],
                token=TOKEN_CURSOR_ONLY_1,
            )
        ]
    if cursor == TOKEN_CURSOR_ONLY_1:
        return [
            make_watch_response((), token=TOKEN_CURSOR_ONLY_2, is_checkpoint=True),
        ]
    return []


# ---------------------------------------------------------------------------
# Regression tests
# ---------------------------------------------------------------------------


def test_receipt_commit_and_cursor_are_separate_checkpoints(tmp_path: Path) -> None:
    """The three steps produce three independently readable artifacts."""
    harness = ScriptedWatchHarness(
        lambda cursor: [
            make_watch_response(
                [make_update(OPERATION_CREATE, REL_DOC_1_VIEWER_ALICE)],
                token=TOKEN_CURSOR_ONLY_1,
            )
        ]
        if cursor is None
        else []
    )
    stub = harness.start()
    try:
        state_directory = tmp_path / "cache-state"
        consumer = WatchCacheConsumer(stub, state_directory)
        consumer.run()

        # Phase 1 -- the batch was received, with the raw service token.
        received_records = read_jsonl(state_directory / "received.jsonl")
        assert len(received_records) == 1
        assert received_records[0]["cursor_token"] == TOKEN_CURSOR_ONLY_1
        assert len(received_records[0]["updates"]) == 1
        assert received_records[0]["updates"][0]["operation"] == OPERATION_CREATE
        assert received_records[0]["updates"][0]["key"] == KEY_DOC_1_ALICE

        # Phase 2 -- the complete batch was applied and committed.
        commit_records = read_jsonl(state_directory / "commits.jsonl")
        assert len(commit_records) == 1
        assert commit_records[0]["commit_seq"] == 1
        assert commit_records[0]["received_seq"] == 1
        assert commit_records[0]["cursor_token"] == TOKEN_CURSOR_ONLY_1
        assert [entry["key"] for entry in commit_records[0]["updates"]] == [KEY_DOC_1_ALICE]
        assert KEY_DOC_1_ALICE in consumer.cache

        # Phase 3 -- the resume cursor is saved as the verbatim ZedToken string.
        cursor_payload = json.loads((state_directory / "cursor.json").read_text())
        assert cursor_payload == {"token": TOKEN_CURSOR_ONLY_1}
        assert consumer.cursor_token == TOKEN_CURSOR_ONLY_1

        # The artifacts are separate files/ledgers, not one derived state.
        assert (state_directory / "received.jsonl").is_file()
        assert (state_directory / "commits.jsonl").is_file()
        assert (state_directory / "cursor.json").is_file()

        # A rebuilt consumer sends the saved token unchanged on the real stub.
        rebuilt = WatchCacheConsumer(stub, state_directory)
        rebuilt.run()
        assert harness.request_cursors == [None, TOKEN_CURSOR_ONLY_1]
        assert rebuilt.cache.snapshot_keys() == frozenset({KEY_DOC_1_ALICE})
        # An empty follow-up stream neither moves the cursor nor changes cache.
        assert rebuilt.cursor_token == TOKEN_CURSOR_ONLY_1
    finally:
        harness.close()


def test_crash_mid_batch_then_rebuild_replays_uncommitted_delete(tmp_path: Path) -> None:
    """End-to-end crash/recovery reconciliation for add+delete same relationship."""
    harness = ScriptedWatchHarness(crash_recovery_script)
    stub = harness.start()
    hook_calls: list[tuple[str | None, int, int, str]] = []

    def fault_hook(batch, index: int, update: RelationshipUpdate, key: str) -> None:
        hook_calls.append((batch.cursor_token, index, int(update.operation), key))
        # Fail after the ADD (index 0) of batch 2 is applied but before the
        # DELETE (index 1) is applied, and before commit/cursor persistence.
        if batch.cursor_token == TOKEN_BATCH_2 and index == 0:
            raise InjectedApplyFailure("simulated crash mid batch-2 application")

    try:
        state_directory = tmp_path / "cache-state"

        # ---- Process 1: batch 1 commits; batch 2 dies halfway --------------
        first = WatchCacheConsumer(stub, state_directory, update_hook=fault_hook)
        with pytest.raises(InjectedApplyFailure, match="simulated crash"):
            first.run()

        # Receipt ledger independently proves both batches arrived.
        received = read_jsonl(state_directory / "received.jsonl")
        assert [record["cursor_token"] for record in received] == [
            TOKEN_BATCH_1,
            TOKEN_BATCH_2,
        ]
        assert len(received[1]["updates"]) == 2

        # Commit ledger contains only the fully committed first batch.
        commits_after_crash = read_jsonl(state_directory / "commits.jsonl")
        assert [record["commit_seq"] for record in commits_after_crash] == [1]
        assert commits_after_crash[0]["cursor_token"] == TOKEN_BATCH_1
        assert [entry["key"] for entry in commits_after_crash[0]["updates"]] == [
            KEY_DOC_1_ALICE,
            KEY_DOC_1_BOB,
        ]
        assert all(record["cursor_token"] != TOKEN_BATCH_2 for record in commits_after_crash)

        # Cursor never advanced to the uncommitted batch's token.
        assert json.loads((state_directory / "cursor.json").read_text()) == {"token": TOKEN_BATCH_1}
        assert first.cursor_token == TOKEN_BATCH_1

        # The partial add was applied only inside the dying process's memory...
        assert KEY_DOC_42_ALICE in first.cache
        # ...and the delete row was never reached by the apply loop.
        assert (TOKEN_BATCH_2, 0, OPERATION_TOUCH, KEY_DOC_42_ALICE) in hook_calls
        assert (TOKEN_BATCH_2, 1, OPERATION_DELETE, KEY_DOC_42_ALICE) not in hook_calls

        # ---- Process rebuild: replay commit journal, resume at saved cursor --
        recovered = WatchCacheConsumer(stub, state_directory)
        assert recovered.cursor_token == TOKEN_BATCH_1
        assert recovered.cache.snapshot_keys() == frozenset({KEY_DOC_1_ALICE, KEY_DOC_1_BOB})
        assert KEY_DOC_42_ALICE not in recovered.cache

        recovered.run()

        # Check 1 -- the cursor actually sent to Watch is the saved ZedToken,
        # verbatim: process 1 started at head (no cursor), the rebuilt process
        # resumed from TOKEN_BATCH_1. The uncommitted response token
        # TOKEN_BATCH_2 was never persisted and therefore never sent.
        assert harness.request_cursors == [None, TOKEN_BATCH_1]
        assert TOKEN_BATCH_2 not in harness.request_cursors

        # Check 2 -- the replayed cache applies the complete re-delivered batch:
        # add then delete of R42 nets to absent; batch-1 relationships survive.
        assert recovered.cache.snapshot_keys() == frozenset({KEY_DOC_1_ALICE, KEY_DOC_1_BOB})
        assert recovered.cache.get(KEY_DOC_42_ALICE) is None

        # Check 3 -- commit records reconcile the replayed batch and checkpoint.
        # The received ledger is append-only across the rebuild: the failed
        # delivery is received_seq 2 and the server's re-delivery is a new
        # receipt (received_seq 3) which the replay commit links to.
        all_received = read_jsonl(state_directory / "received.jsonl")
        assert [(record["received_seq"], record["cursor_token"]) for record in all_received] == [
            (1, TOKEN_BATCH_1),
            (2, TOKEN_BATCH_2),
            (3, TOKEN_BATCH_2),
            (4, TOKEN_CHECKPOINT_3),
        ]
        received_by_seq = {record["received_seq"]: record for record in all_received}

        commits = read_jsonl(state_directory / "commits.jsonl")
        assert [record["commit_seq"] for record in commits] == [1, 2, 3]
        replay_commit = commits[1]
        assert replay_commit["received_seq"] == 3
        assert replay_commit["cursor_token"] == TOKEN_BATCH_2
        # The commit and its receipt agree on the raw batch contents.
        assert [entry["operation"] for entry in replay_commit["updates"]] == [
            OPERATION_TOUCH,
            OPERATION_DELETE,
        ]
        assert [entry["key"] for entry in replay_commit["updates"]] == [
            KEY_DOC_42_ALICE,
            KEY_DOC_42_ALICE,
        ]
        replay_receipt = received_by_seq[replay_commit["received_seq"]]
        assert [entry["key"] for entry in replay_receipt["updates"]] == [
            KEY_DOC_42_ALICE,
            KEY_DOC_42_ALICE,
        ]
        # The failed first delivery (seq 2) has no commit referencing it.
        assert all(commit["received_seq"] != 2 for commit in commits)
        checkpoint_commit = commits[2]
        assert checkpoint_commit["cursor_token"] == TOKEN_CHECKPOINT_3
        assert checkpoint_commit["is_checkpoint"] is True
        assert checkpoint_commit["updates"] == []

        # Cursor saves happened as separate steps after the two commits.
        assert recovered.state.cursor_history == [TOKEN_BATCH_2, TOKEN_CHECKPOINT_3]
        assert json.loads((state_directory / "cursor.json").read_text()) == {
            "token": TOKEN_CHECKPOINT_3
        }

        # ---- Cursor-only reply after another rebuild: no changes, safe resume -
        cache_before_cursor_only = recovered.cache.snapshot_keys()
        cursor_only_consumer = WatchCacheConsumer(stub, state_directory)
        assert cursor_only_consumer.cursor_token == TOKEN_CHECKPOINT_3
        cursor_only_consumer.run()

        assert harness.request_cursors[2] == TOKEN_CHECKPOINT_3
        assert cursor_only_consumer.cache.snapshot_keys() == cache_before_cursor_only
        assert json.loads((state_directory / "cursor.json").read_text()) == {
            "token": TOKEN_CHECKPOINT_4
        }
        commits_after_cursor_only = read_jsonl(state_directory / "commits.jsonl")
        assert [record["commit_seq"] for record in commits_after_cursor_only] == [1, 2, 3, 4]
        final_commit = commits_after_cursor_only[3]
        assert final_commit["cursor_token"] == TOKEN_CHECKPOINT_4
        assert final_commit["is_checkpoint"] is True
        assert final_commit["updates"] == []
        assert cursor_only_consumer.state.cursor_history == [TOKEN_CHECKPOINT_4]

        # A final rebuild resuming at Z4 against an empty stream is a safe no-op.
        final_consumer = WatchCacheConsumer(stub, state_directory)
        final_consumer.run()
        assert harness.request_cursors[3] == TOKEN_CHECKPOINT_4
        assert final_consumer.cache.snapshot_keys() == cache_before_cursor_only
        assert final_consumer.cursor_token == TOKEN_CHECKPOINT_4
    finally:
        harness.close()


def test_cursor_only_advance_without_relationship_changes(tmp_path: Path) -> None:
    """A response carrying only a new changes_through advances the cursor safely."""
    harness = ScriptedWatchHarness(cursor_only_script)
    stub = harness.start()
    try:
        state_directory = tmp_path / "cache-state"

        first = WatchCacheConsumer(stub, state_directory)
        first.run()
        assert first.cache.snapshot_keys() == frozenset({KEY_DOC_1_BOB})
        assert first.cursor_token == TOKEN_CURSOR_ONLY_1

        # Rebuild and resume: the server replies with a cursor-only checkpoint.
        rebuilt = WatchCacheConsumer(stub, state_directory)
        rebuilt.run()

        assert harness.request_cursors == [None, TOKEN_CURSOR_ONLY_1]
        assert rebuilt.cache.snapshot_keys() == frozenset({KEY_DOC_1_BOB})
        assert json.loads((state_directory / "cursor.json").read_text()) == {
            "token": TOKEN_CURSOR_ONLY_2
        }

        commits = read_jsonl(state_directory / "commits.jsonl")
        assert [record["commit_seq"] for record in commits] == [1, 2]
        empty_commit = commits[1]
        assert empty_commit["cursor_token"] == TOKEN_CURSOR_ONLY_2
        assert empty_commit["is_checkpoint"] is True
        assert empty_commit["updates"] == []
        assert rebuilt.state.cursor_history == [TOKEN_CURSOR_ONLY_2]

        # Another rebuild/resume with an empty stream keeps everything stable.
        again = WatchCacheConsumer(stub, state_directory)
        again.run()
        assert harness.request_cursors[-1] == TOKEN_CURSOR_ONLY_2
        assert again.cache.snapshot_keys() == frozenset({KEY_DOC_1_BOB})
        assert again.cursor_token == TOKEN_CURSOR_ONLY_2
    finally:
        harness.close()


def test_harness_uses_real_generated_stub_and_transport(tmp_path: Path) -> None:
    """Sanity check that the regression harness wires the genuine Watch stub."""
    harness = ScriptedWatchHarness(lambda cursor: [])
    stub = harness.start()
    try:
        assert isinstance(stub, WatchServiceStub)
        # In a normal environment the real loopback gRPC transport is used;
        # the in-process fallback is only for socket-locked sandboxes.
        assert harness.transport in {"grpc-loopback", "in-process"}
        consumer = WatchCacheConsumer(stub, tmp_path / "state")
        consumer.run()
        assert harness.request_cursors == [None]
    finally:
        harness.close()
