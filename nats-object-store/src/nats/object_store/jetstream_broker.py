"""Real JetStream adapter implementing the object store broker protocol."""

from __future__ import annotations

import re
from datetime import timedelta
from uuid import uuid4

from nats.jetstream import JetStream, OrderedConsumerConfig, StreamConfig
from nats.jetstream.errors import JetStreamError, MessageNotFoundError, StreamNotFoundError
from nats.object_store.broker import (
    PublishResult,
    StoredMessage,
)
from nats.object_store.errors import (
    BucketExistsError,
    BucketNotFoundError,
    InvalidBucketNameError,
    ObjectAlreadyExistsError,
    ObjectNotFoundError,
)

VALID_BUCKET_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
WRONG_LAST_SEQUENCE = 10071
STREAM_NAME_IN_USE = 10058


class JetStreamBroker:
    """Broker backed by a single JetStream stream shaped ``OBJ_<bucket>``."""

    def __init__(self, bucket: str, jetstream: JetStream) -> None:
        if not VALID_BUCKET_RE.match(bucket):
            raise InvalidBucketNameError(bucket)
        self.name = bucket
        self._stream_name = f"OBJ_{bucket}"
        self._jetstream = jetstream

    @classmethod
    async def create(
        cls,
        jetstream: JetStream,
        bucket: str,
        *,
        description: str | None = None,
        ttl: timedelta | None = None,
        storage: str = "file",
        replicas: int = 1,
        max_bytes: int | None = None,
        max_value_size: int | None = None,
        compression: bool = False,
        metadata: dict[str, str] | None = None,
    ) -> "JetStreamBroker":
        """Create the backing stream and return a broker bound to it."""
        if not VALID_BUCKET_RE.match(bucket):
            raise InvalidBucketNameError(bucket)

        config = StreamConfig(
            name=f"OBJ_{bucket}",
            description=description,
            subjects=[f"$O.{bucket}.>"],
            max_bytes=max_bytes,
            max_msg_size=max_value_size,
            max_age=ttl,
            storage=storage,
            num_replicas=replicas,
            discard="new",
            allow_rollup_hdrs=True,
            deny_delete=True,
            allow_direct=True,
            compression="s2" if compression else None,
            metadata=metadata,
        )
        try:
            await jetstream.create_stream(config)
        except JetStreamError as exc:
            if exc.error_code == STREAM_NAME_IN_USE:
                raise BucketExistsError(bucket) from exc
            raise
        return cls(bucket, jetstream)

    @classmethod
    async def bind(cls, jetstream: JetStream, bucket: str) -> "JetStreamBroker":
        """Bind to an existing object store stream."""
        if not VALID_BUCKET_RE.match(bucket):
            raise InvalidBucketNameError(bucket)
        try:
            await jetstream.get_stream(f"OBJ_{bucket}")
        except StreamNotFoundError as exc:
            raise BucketNotFoundError(bucket) from exc
        return cls(bucket, jetstream)

    async def delete_bucket(self) -> None:
        try:
            await self._jetstream.delete_stream(self._stream_name)
        except StreamNotFoundError as exc:
            raise BucketNotFoundError(self.name) from exc

    def new_segment(self) -> str:
        return uuid4().hex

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
        try:
            ack = await self._jetstream.publish(subject, data, headers=headers)
        except JetStreamError as exc:
            if exc.error_code == WRONG_LAST_SEQUENCE:
                raise ObjectAlreadyExistsError(str(exc)) from exc
            raise
        return PublishResult(sequence=ack.sequence or 0, duplicate=ack.duplicate)

    async def last_message(self, subject: str) -> StoredMessage:
        stream = await self._jetstream.get_stream(self._stream_name)
        try:
            message = await stream.get_last_message_for_subject(subject)
        except MessageNotFoundError as exc:
            raise ObjectNotFoundError(subject) from exc
        return self._to_stored_message(message)

    async def subject_messages(self, subject: str) -> list[StoredMessage]:
        config = OrderedConsumerConfig(filter_subjects=[subject], deliver_policy="all")
        consumer = await self._jetstream.ordered_consumer(self._stream_name, config)
        try:
            stream = await consumer.messages()
            messages: list[StoredMessage] = []
            async for message in stream:
                messages.append(self._to_stored_message(message))
                if message.metadata.num_pending == 0:
                    break
        finally:
            await consumer.close()
        return messages

    async def purge_subject(self, subject: str) -> None:
        stream = await self._jetstream.get_stream(self._stream_name)
        await stream.purge(filter=subject)

    async def meta_subjects(self) -> list[str]:
        info = await self._jetstream.get_stream_info(self._stream_name)
        prefix = f"$O.{self.name}.M."
        subjects = info.state.subjects or {}
        if subjects:
            return sorted(subject for subject in subjects if subject.startswith(prefix))

        # Fall back to a filtered info request when state carries no subjects.
        filtered = await self._jetstream.get_stream_info(
            self._stream_name,
            subjects_filter=f"{prefix}>",
        )
        return sorted(subject for subject in (filtered.state.subjects or {}) if subject.startswith(prefix))

    @staticmethod
    def _to_stored_message(message) -> StoredMessage:
        headers = dict(message.headers) if getattr(message, "headers", None) else None
        if hasattr(message, "metadata"):
            sequence = message.metadata.sequence.stream
            time = message.metadata.timestamp
        else:
            sequence = message.sequence
            time = message.time
        return StoredMessage(
            subject=message.subject,
            data=message.data,
            sequence=sequence,
            time=time,
            headers=headers,
        )
