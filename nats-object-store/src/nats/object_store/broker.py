"""Storage broker abstractions and an in-memory fake.

The object store speaks to a small, JetStream-shaped protocol rather than to
a concrete client. Two implementations exist:

* :class:`FakeBroker` — an in-memory broker used by the test-suite. Every
  successful chunk publish is stored under a *segment*: a unique subject
  token allocated when an upload starts, which makes staged data observable
  and distinguishable between interleaved uploads.
* :class:`JetStreamBroker` (in :mod:`nats.object_store.jetstream_broker`) —
  the real adapter backed by a JetStream stream, exposing the same semantics.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, runtime_checkable
from uuid import uuid4

from nats.object_store.errors import ObjectAlreadyExistsError, ObjectNotFoundError

#: Header used for optimistic concurrency on the metadata subject. The value
#: is the expected last stream sequence for that subject (0 means "no message
#: yet"). A mismatched publish is rejected with error code 10071.
EXPECTED_LAST_SUBJECT_SEQUENCE = "Nats-Expected-Last-Subject-Sequence"

#: Rollup header: replace the contents of the publish subject with this one
#: message, discarding earlier messages on it.
MSG_ROLLUP = "Nats-Rollup"
MSG_ROLLUP_SUBJECT = "sub"

#: JetStream "wrong last sequence" API error code, mirrored by the fake.
ERR_WRONG_LAST_SEQUENCE = 10071

VALID_BUCKET_RE = re.compile(r"^[a-zA-Z0-9_-]+$")


@dataclass(slots=True)
class StoredMessage:
    """A message held by a broker, mirroring a JetStream stream message."""

    subject: str
    data: bytes
    sequence: int
    time: datetime
    headers: dict[str, str] | None = None


@dataclass(slots=True)
class PublishResult:
    """Result of a acknowledged publish."""

    sequence: int
    duplicate: bool = False


@dataclass(slots=True)
class SegmentInfo:
    """Observed state of one distinguishable storage segment."""

    segment: str
    subject: str
    messages: int
    bytes: int


@runtime_checkable
class ObjectStoreBroker(Protocol):
    """JetStream-shaped surface the object store is built on.

    A bucket maps to one stream whose subjects are::

        $O.<bucket>.C.<segment>   chunk subjects, one segment per upload
        $O.<bucket>.M.<name>      metadata subject, one per object name
    """

    name: str

    def new_segment(self) -> str:
        """Allocate a unique, distinguishable segment token for one upload."""
        ...

    def chunk_subject(self, segment: str) -> str:
        """Return the chunk subject for a previously allocated segment."""
        ...

    def meta_subject(self, object_name: str) -> str:
        """Return the metadata subject for an object name."""
        ...

    async def publish(
        self,
        subject: str,
        data: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> PublishResult:
        """Publish and wait for the storage acknowledgement.

        Implementations must enforce ``Nats-Expected-Last-Subject-Sequence``
        when present, raising :class:`ObjectAlreadyExistsError` on mismatch.
        """
        ...

    async def last_message(self, subject: str) -> StoredMessage:
        """Return the last message stored on a subject.

        Raises :class:`ObjectNotFoundError` when the subject has no live
        messages.
        """
        ...

    async def subject_messages(self, subject: str) -> list[StoredMessage]:
        """Return all live messages on a subject, in stream order."""
        ...

    async def purge_subject(self, subject: str) -> None:
        """Remove every live message stored on a subject."""
        ...

    async def meta_subjects(self) -> list[str]:
        """Return the metadata subjects the bucket has ever used."""
        ...


@dataclass(slots=True)
class _SubjectState:
    """Internal bookkeeping for one subject in the fake broker."""

    messages: list[StoredMessage] = field(default_factory=list)
    ever_used: bool = False


class FakeBroker:
    """In-memory :class:`ObjectStoreBroker` for deterministic testing.

    Each normal upload gets its own segment via :meth:`new_segment`, and every
    chunk is stored on that segment's subject. :meth:`segments` therefore gives
    tests a direct view of which staged data is still retained after commits,
    conflicts, aborts and deletes.
    """

    def __init__(self, name: str) -> None:
        if not VALID_BUCKET_RE.match(name):
            raise ValueError(f"invalid bucket name: {name}")
        self.name = name
        self._seq = 0
        self._subjects: dict[str, _SubjectState] = {}
        self._segments: set[str] = set()

    def new_segment(self) -> str:
        segment = uuid4().hex
        if segment in self._segments:
            return self.new_segment()
        self._segments.add(segment)
        subject = self.chunk_subject(segment)
        self._subjects.setdefault(subject, _SubjectState(ever_used=True))
        return segment

    def chunk_subject(self, segment: str) -> str:
        return f"$O.{self.name}.C.{segment}"

    def meta_subject(self, object_name: str) -> str:
        return f"$O.{self.name}.M.{object_name}"

    async def publish(
        self,
        subject: str,
        data: bytes,
        *,
        headers: dict[str, str] | None = None,
    ) -> PublishResult:
        state = self._subjects.setdefault(subject, _SubjectState())
        state.ever_used = True

        if headers and EXPECTED_LAST_SUBJECT_SEQUENCE in headers:
            expected = int(headers[EXPECTED_LAST_SUBJECT_SEQUENCE])
            current = state.messages[-1].sequence if state.messages else 0
            if current != expected:
                raise ObjectAlreadyExistsError(f"wrong last sequence: expected {expected}, current {current}")

        self._seq += 1
        message = StoredMessage(
            subject=subject,
            data=bytes(data),
            sequence=self._seq,
            time=datetime.now(UTC),
            headers=dict(headers) if headers else None,
        )
        state.messages.append(message)

        if headers and headers.get(MSG_ROLLUP) == MSG_ROLLUP_SUBJECT:
            state.messages = [message]

        return PublishResult(sequence=message.sequence)

    async def last_message(self, subject: str) -> StoredMessage:
        state = self._subjects.get(subject)
        if not state or not state.messages:
            raise ObjectNotFoundError(f"no message on subject {subject}")
        return state.messages[-1]

    async def subject_messages(self, subject: str) -> list[StoredMessage]:
        state = self._subjects.get(subject)
        if state is None:
            return []
        return list(state.messages)

    async def purge_subject(self, subject: str) -> None:
        state = self._subjects.get(subject)
        if state is not None:
            state.messages = []

    async def meta_subjects(self) -> list[str]:
        prefix = f"$O.{self.name}.M."
        return sorted(subject for subject in self._subjects if subject.startswith(prefix))

    # --- test-only introspection -----------------------------------------

    def segments(self) -> list[SegmentInfo]:
        """Return the retained state of every allocated chunk segment.

        Purged segments stay visible with zero messages, so tests can assert
        both survival of committed data and cleanup of uncommitted data.
        """
        result: list[SegmentInfo] = []
        for segment in sorted(self._segments):
            subject = self.chunk_subject(segment)
            state = self._subjects.get(subject)
            messages = state.messages if state else []
            result.append(
                SegmentInfo(
                    segment=segment,
                    subject=subject,
                    messages=len(messages),
                    bytes=sum(len(m.data) for m in messages),
                )
            )
        return result

    def segment_for(self, segment: str) -> SegmentInfo:
        """Return the retained state of a single segment."""
        subject = self.chunk_subject(segment)
        state = self._subjects.get(subject)
        messages = state.messages if state else []
        return SegmentInfo(
            segment=segment,
            subject=subject,
            messages=len(messages),
            bytes=sum(len(m.data) for m in messages),
        )

    def total_messages(self) -> int:
        """Count every live message across the bucket's subjects."""
        return sum(len(state.messages) for state in self._subjects.values())
