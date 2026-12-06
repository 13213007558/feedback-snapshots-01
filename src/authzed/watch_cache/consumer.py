"""Watch-driven local permission cache consumer.

The consumer turns the Authzed v1 ``WatchService`` stream into a local
relationship cache while keeping three concerns independently observable and
durable:

1. **Receive** -- every ``WatchResponse`` is recorded in the received ledger
   with the server-returned ``changes_through`` ZedToken captured verbatim.
2. **Commit** -- all updates of a batch are applied to the cache as one
   ordered batch; only after the full application succeeds is a commit record
   appended to the commit journal (the replay source after a rebuild).
3. **Cursor save** -- the resume cursor is persisted as the exact token string
   from the response, and only after the commit is durable. It is never derived
   from event counts, sequence numbers or token ordering.

Restarting the process means constructing a new ``WatchCacheConsumer`` over the
same state directory: the cache is rebuilt by replaying the commit journal and
the next Watch request carries the persisted cursor verbatim. Batches whose
commit/cursor was not durably recorded are therefore re-delivered by the
server and applied again; update application is idempotent for the
create/touch/delete semantics used by Watch.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Protocol

from authzed.api.v1.core_pb2 import RelationshipUpdate, ZedToken
from authzed.api.v1.watch_service_pb2 import WatchKind, WatchRequest, WatchResponse

from .model import PermissionCache
from .state import CommitRecord, ReceivedBatch, StateStore, UpdateEntry


class WatchStream(Protocol):
    """The subset of ``WatchServiceStub`` used by the consumer.

    The real generated ``WatchServiceStub`` satisfies this structurally, so the
    regression suite can wire the genuine stub to a real local gRPC transport
    (or an in-process transport during sandboxed local validation).
    """

    def Watch(self, request: WatchRequest) -> Iterator[WatchResponse]: ...


#: Observer invoked after each update is applied, carrying the batch it belongs
#: to. Regression tests use it to raise mid-batch and simulate a crash.
BatchUpdateHook = Callable[[ReceivedBatch, int, RelationshipUpdate, str], None]


class WatchCacheConsumer:
    """Consume Authzed Watch updates into a durable local permission cache."""

    def __init__(
        self,
        watch: WatchStream,
        state_directory: str | Path,
        *,
        update_hook: BatchUpdateHook | None = None,
        object_types: Sequence[str] | None = None,
    ) -> None:
        self._watch = watch
        self.state = StateStore(state_directory)
        self._update_hook = update_hook
        self._object_types: tuple[str, ...] = tuple(object_types or ())

        # Process rebuild: reconstruct the cache strictly from committed records.
        self.cache = PermissionCache.replay(self.state.replay_updates())

        self._received_seq = max((batch.received_seq for batch in self.state.received), default=0)
        self._commit_seq = max((commit.commit_seq for commit in self.state.commits), default=0)

    @property
    def cursor_token(self) -> str | None:
        """The cursor that will be (or was) sent on the next Watch request."""
        return self.state.cursor_token

    @property
    def received_batches(self) -> list[ReceivedBatch]:
        return self.state.received

    @property
    def commits(self) -> list[CommitRecord]:
        return self.state.commits

    def build_watch_request(self) -> WatchRequest:
        """Build the Watch request from the persisted cursor, verbatim."""
        request = WatchRequest(
            optional_update_kinds=[
                WatchKind.WATCH_KIND_INCLUDE_RELATIONSHIP_UPDATES,
                WatchKind.WATCH_KIND_INCLUDE_CHECKPOINTS,
            ],
        )
        if self._object_types:
            request.optional_object_types.extend(self._object_types)
        token = self.state.cursor_token
        if token is not None:
            # The ZedToken is rebuilt from the saved string unchanged; no
            # parsing, counting or ordering of the token value happens here.
            # CopyFrom (rather than attribute assignment) is compatible with all
            # supported protobuf Python runtimes.
            request.optional_start_cursor.CopyFrom(ZedToken(token=token))
        return request

    def run(self) -> None:
        """Consume one Watch stream until the server closes it.

        A failure while applying a batch propagates to the caller: no commit
        record and no cursor advance are written for that batch. The caller
        can rebuild the consumer from the same state directory and resume.
        """
        request = self.build_watch_request()
        stream = self._watch.Watch(request)
        for response in stream:
            self.handle_response(response)

    def handle_response(self, response: WatchResponse) -> None:
        """Process one WatchResponse through receive -> commit -> cursor."""
        cursor_token: str | None = None
        if response.HasField("changes_through") and response.changes_through.token:
            cursor_token = response.changes_through.token

        entries = tuple(UpdateEntry.from_update(update) for update in response.updates)

        # Phase 1: record receipt of the batch exactly as delivered.
        self._received_seq += 1
        received = ReceivedBatch(
            received_seq=self._received_seq,
            cursor_token=cursor_token,
            is_checkpoint=bool(response.is_checkpoint),
            updates=entries,
        )
        self.state.record_received(received)

        # Phase 2: apply the complete ordered batch and only then commit it.
        def on_applied(index: int, update: RelationshipUpdate, key: str) -> None:
            if self._update_hook is not None:
                self._update_hook(received, index, update, key)

        self.cache.apply_updates(response.updates, on_applied=on_applied)

        self._commit_seq += 1
        commit = CommitRecord(
            commit_seq=self._commit_seq,
            received_seq=received.received_seq,
            cursor_token=cursor_token,
            is_checkpoint=received.is_checkpoint,
            updates=entries,
        )
        self.state.record_commit(commit)

        # Phase 3: save the resume cursor verbatim, after the commit is durable.
        if cursor_token is not None:
            self.state.save_cursor(cursor_token)
