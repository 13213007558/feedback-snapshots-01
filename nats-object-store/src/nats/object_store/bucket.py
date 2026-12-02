"""Bucket factory helpers for object stores."""

from __future__ import annotations

from datetime import timedelta

from nats.jetstream import JetStream
from nats.object_store import ObjectStore
from nats.object_store.broker import FakeBroker
from nats.object_store.errors import InvalidBucketNameError
from nats.object_store.jetstream_broker import VALID_BUCKET_RE, JetStreamBroker


async def create_object_store(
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
) -> ObjectStore:
    """Create an object store bucket backed by a new JetStream stream."""
    broker = await JetStreamBroker.create(
        jetstream,
        bucket,
        description=description,
        ttl=ttl,
        storage=storage,
        replicas=replicas,
        max_bytes=max_bytes,
        max_value_size=max_value_size,
        compression=compression,
        metadata=metadata,
    )
    return ObjectStore(bucket, broker)


async def object_store(jetstream: JetStream, bucket: str) -> ObjectStore:
    """Bind to an existing object store bucket."""
    broker = await JetStreamBroker.bind(jetstream, bucket)
    return ObjectStore(bucket, broker)


async def delete_object_store(jetstream: JetStream, bucket: str) -> None:
    """Delete an object store bucket and its backing stream."""
    broker = await JetStreamBroker.bind(jetstream, bucket)
    await broker.delete_bucket()


def fake_object_store(bucket: str) -> ObjectStore:
    """Create an object store backed by the in-memory fake broker.

    The broker is reachable via ``store._broker`` for segment introspection in
    tests; prefer :func:`fake_broker` when the broker is needed directly.
    """
    if not VALID_BUCKET_RE.match(bucket):
        raise InvalidBucketNameError(bucket)
    return ObjectStore(bucket, FakeBroker(bucket))


def fake_broker(bucket: str) -> FakeBroker:
    """Create a standalone in-memory broker for testing."""
    if not VALID_BUCKET_RE.match(bucket):
        raise InvalidBucketNameError(bucket)
    return FakeBroker(bucket)
