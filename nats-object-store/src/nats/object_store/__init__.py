"""JetStream-backed object store.

An object store bucket holds opaque objects split into chunks. Each upload is
staged on its own *segment* (a unique chunk subject) and only becomes visible
when a metadata message is committed to the object's metadata subject. This
separation means writing the data segment and switching the visible version
can happen at different times:

* :meth:`ObjectStore.put` stages data and commits in one call.
* :meth:`ObjectStore.stage` / :meth:`StagedUpload.commit` expose the two
  phases separately, including an ``expected_revision`` option so an approval
  written against an older version fails cleanly when a newer version of the
  same object name already exists. On any failed commit the staged segment is
  purged, so uncommitted data never accumulates.
"""

from __future__ import annotations

import base64
import io
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from typing import TYPE_CHECKING, BinaryIO

from nats.object_store.broker import (
    EXPECTED_LAST_SUBJECT_SEQUENCE,
    MSG_ROLLUP,
    MSG_ROLLUP_SUBJECT,
    ObjectStoreBroker,
)
from nats.object_store.errors import (
    BadObjectMetaError,
    BucketNotFoundError,
    DigestMismatchError,
    InvalidBucketNameError,
    InvalidObjectNameError,
    ObjectAlreadyExistsError,
    ObjectNotFoundError,
    ObjectStoreError,
    UploadConflictError,
)

if TYPE_CHECKING:
    from nats.object_store.broker import StoredMessage

DEFAULT_CHUNK_SIZE = 128 * 1024
DIGEST_PREFIX = "SHA-256="

VALID_BUCKET_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
VALID_NAME_RE = re.compile(r"^[-/_=\.a-zA-Z0-9]+$")


def _bucket_valid(name: str) -> bool:
    return bool(name) and bool(VALID_BUCKET_RE.match(name))


def _name_valid(name: str) -> bool:
    return bool(name) and name[0] != "." and name[-1] != "." and bool(VALID_NAME_RE.match(name))


def _encode_digest(digest: bytes) -> str:
    return DIGEST_PREFIX + base64.urlsafe_b64encode(digest).decode()


def _decode_digest(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.removeprefix(DIGEST_PREFIX).removeprefix(DIGEST_PREFIX.lower()))


@dataclass(slots=True)
class ObjectMeta:
    """User-settable metadata for an object."""

    name: str
    description: str | None = None
    headers: dict[str, str] | None = None
    chunk_size: int = DEFAULT_CHUNK_SIZE


@dataclass(slots=True)
class ObjectInfo:
    """Stored metadata describing one object version."""

    name: str
    bucket: str
    nuid: str
    """Segment token whose chunk subject holds this version's data."""

    size: int
    chunks: int
    digest: str
    mtime: datetime
    description: str | None = None
    headers: dict[str, str] | None = None
    chunk_size: int = DEFAULT_CHUNK_SIZE
    deleted: bool = False
    revision: int = 0
    """Stream sequence of the metadata message that published this info."""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "bucket": self.bucket,
            "nuid": self.nuid,
            "size": self.size,
            "chunks": self.chunks,
            "digest": self.digest,
            "mtime": self.mtime.isoformat(),
            "description": self.description,
            "headers": self.headers,
            "options": {"max_chunk_size": self.chunk_size},
            "deleted": self.deleted,
        }

    @classmethod
    def from_dict(cls, data: dict, *, bucket: str, revision: int) -> ObjectInfo:
        try:
            options = data.get("options") or {}
            return cls(
                name=data["name"],
                bucket=data.get("bucket", bucket),
                nuid=data["nuid"],
                size=int(data["size"]),
                chunks=int(data["chunks"]),
                digest=data.get("digest", ""),
                mtime=datetime.fromisoformat(data["mtime"]),
                description=data.get("description"),
                headers=data.get("headers"),
                chunk_size=int(options.get("max_chunk_size", DEFAULT_CHUNK_SIZE)),
                deleted=bool(data.get("deleted", False)),
                revision=revision,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise BadObjectMetaError(f"cannot parse object metadata: {exc}") from exc


@dataclass(slots=True)
class ObjectResult:
    """Object metadata together with its read-back bytes."""

    info: ObjectInfo
    data: bytes = b""


@dataclass(slots=True)
class StagedUpload:
    """A data segment that has been written but not yet committed.

    The upload remains invisible to :meth:`ObjectStore.get` until
    :meth:`commit` publishes the metadata message. Discard the object without
    committing (or call :meth:`abort`) and the staged segment is purged.
    """

    store: "ObjectStore"
    name: str
    segment: str
    size: int
    chunks: int
    digest: str
    chunk_size: int
    description: str | None
    headers: dict[str, str] | None
    _finalized: bool = False
    _info: ObjectInfo | None = field(default=None, repr=False)

    @property
    def info(self) -> ObjectInfo | None:
        """Metadata of the committed version, or None while still staged."""
        return self._info

    async def commit(self, *, expected_revision: int | None = None) -> ObjectInfo:
        """Publish the metadata message, switching the visible version.

        Args:
            expected_revision: When given, the commit only succeeds if the
                current metadata revision of this object equals it. Use ``0``
                to require that no version exists yet. On conflict the staged
                segment is purged and :class:`UploadConflictError` is raised.
        """
        if self._finalized:
            raise ObjectStoreError("staged upload has already been committed or aborted")
        try:
            info = await self.store._commit(self, expected_revision=expected_revision)
        except Exception:
            await self.abort()
            raise
        self._finalized = True
        self._info = info
        return info

    async def abort(self) -> None:
        """Purge the staged segment without publishing metadata."""
        if self._finalized:
            return
        await self.store._abort(self)
        self._finalized = True


class ObjectStore:
    """Object store backed by an :class:`ObjectStoreBroker`."""

    def __init__(self, bucket: str, broker: ObjectStoreBroker) -> None:
        if not _bucket_valid(bucket):
            raise InvalidBucketNameError(bucket)
        self._bucket = bucket
        self._broker = broker

    @property
    def bucket(self) -> str:
        return self._bucket

    # ------------------------------------------------------------------
    # staging / commit
    # ------------------------------------------------------------------

    async def stage(
        self,
        name: str,
        data: bytes | BinaryIO,
        *,
        description: str | None = None,
        headers: dict[str, str] | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> StagedUpload:
        """Write the data segment without switching the visible version.

        The current object (if any) stays readable while the new segment is
        uploaded. Call :meth:`StagedUpload.commit` later to make it visible.
        """
        if not _name_valid(name):
            raise InvalidObjectNameError(name)
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")

        reader = self._as_reader(data)
        segment = self._broker.new_segment()
        chunk_subject = self._broker.chunk_subject(segment)

        hasher = sha256()
        total = 0
        count = 0
        try:
            while True:
                payload = reader.read(chunk_size)
                if not payload:
                    break
                if isinstance(payload, memoryview):
                    payload = bytes(payload)
                hasher.update(payload)
                await self._broker.publish(chunk_subject, payload)
                count += 1
                total += len(payload)
        except Exception:
            await self._broker.purge_subject(chunk_subject)
            raise

        return StagedUpload(
            store=self,
            name=name,
            segment=segment,
            size=total,
            chunks=count,
            digest=_encode_digest(hasher.digest()),
            chunk_size=chunk_size,
            description=description,
            headers=dict(headers) if headers else None,
        )

    async def _commit(self, upload: StagedUpload, *, expected_revision: int | None) -> ObjectInfo:
        info = ObjectInfo(
            name=upload.name,
            bucket=self._bucket,
            nuid=upload.segment,
            size=upload.size,
            chunks=upload.chunks,
            digest=upload.digest,
            mtime=datetime.now(UTC),
            description=upload.description,
            headers=upload.headers,
            chunk_size=upload.chunk_size,
        )

        meta_subject = self._broker.meta_subject(upload.name)
        headers = {MSG_ROLLUP: MSG_ROLLUP_SUBJECT}

        previous: ObjectInfo | None = None
        if expected_revision is not None:
            headers[EXPECTED_LAST_SUBJECT_SEQUENCE] = str(expected_revision)
        else:
            previous = await self._latest_info(upload.name, include_deleted=True)

        try:
            ack = await self._broker.publish(
                meta_subject,
                json.dumps(info.to_dict()).encode(),
                headers=headers,
            )
        except ObjectAlreadyExistsError as exc:
            raise UploadConflictError(
                f"commit for {upload.name!r} rejected: expected revision " f"{expected_revision} is no longer current"
            ) from exc

        info.revision = ack.sequence

        if previous is not None and not previous.deleted and previous.nuid != upload.segment:
            await self._broker.purge_subject(self._broker.chunk_subject(previous.nuid))

        return info

    async def _abort(self, upload: StagedUpload) -> None:
        await self._broker.purge_subject(self._broker.chunk_subject(upload.segment))

    # ------------------------------------------------------------------
    # one-shot convenience
    # ------------------------------------------------------------------

    async def put(
        self,
        name: str,
        data: bytes | BinaryIO,
        *,
        meta: ObjectMeta | None = None,
    ) -> ObjectInfo:
        """Stage and commit an object in one call, replacing any version."""
        if meta is not None and meta.name != name:
            raise InvalidObjectNameError(f"meta name {meta.name!r} does not match object name {name!r}")
        description = meta.description if meta else None
        headers = meta.headers if meta else None
        chunk_size = meta.chunk_size if meta else DEFAULT_CHUNK_SIZE

        upload = await self.stage(
            name,
            data,
            description=description,
            headers=headers,
            chunk_size=chunk_size,
        )
        return await upload.commit()

    async def create(
        self,
        name: str,
        data: bytes | BinaryIO,
        *,
        meta: ObjectMeta | None = None,
    ) -> ObjectInfo:
        """Commit only when no live version of the object exists yet.

        A previously deleted name can be re-created: the commit is guarded by
        the delete marker's revision. A racing live version still wins and
        causes the freshly staged segment to be cleaned up.
        """
        if not _name_valid(name):
            raise InvalidObjectNameError(name)
        description = meta.description if meta else None
        headers = meta.headers if meta else None
        chunk_size = meta.chunk_size if meta else DEFAULT_CHUNK_SIZE

        latest = await self._latest_info(name, include_deleted=True)
        if latest is not None and not latest.deleted:
            raise ObjectAlreadyExistsError(name)
        expected_revision = latest.revision if latest is not None else 0

        upload = await self.stage(name, data, description=description, headers=headers, chunk_size=chunk_size)
        try:
            return await upload.commit(expected_revision=expected_revision)
        except UploadConflictError as exc:
            raise ObjectAlreadyExistsError(name) from exc

    # ------------------------------------------------------------------
    # reads
    # ------------------------------------------------------------------

    async def get_info(self, name: str, *, show_deleted: bool = False) -> ObjectInfo:
        """Return the current metadata for an object."""
        if not _name_valid(name):
            raise InvalidObjectNameError(name)
        info = await self._latest_info(name, include_deleted=show_deleted)
        if info is None:
            raise ObjectNotFoundError(name)
        return info

    async def get(self, name: str) -> ObjectResult:
        """Read back an object, verifying its digest and chunk count."""
        info = await self.get_info(name)

        if info.size == 0:
            return ObjectResult(info=info, data=b"")

        chunk_subject = self._broker.chunk_subject(info.nuid)
        messages = await self._broker.subject_messages(chunk_subject)
        if len(messages) != info.chunks:
            raise DigestMismatchError(f"expected {info.chunks} chunks for {name!r}, found {len(messages)}")

        hasher = sha256()
        buffer = bytearray()
        for message in messages:
            hasher.update(message.data)
            buffer.extend(message.data)

        if _encode_digest(hasher.digest()) != info.digest:
            raise DigestMismatchError(f"digest mismatch for object {name!r}")
        if len(buffer) != info.size:
            raise DigestMismatchError(f"size mismatch for object {name!r}")

        return ObjectResult(info=info, data=bytes(buffer))

    async def delete(self, name: str) -> ObjectInfo:
        """Soft-delete an object and purge its data segment."""
        info = await self.get_info(name)
        info.deleted = True
        info.size = 0
        info.chunks = 0
        info.digest = ""
        info.mtime = datetime.now(UTC)

        meta_subject = self._broker.meta_subject(name)
        ack = await self._broker.publish(
            meta_subject,
            json.dumps(info.to_dict()).encode(),
            headers={MSG_ROLLUP: MSG_ROLLUP_SUBJECT},
        )
        info.revision = ack.sequence
        await self._broker.purge_subject(self._broker.chunk_subject(info.nuid))
        return info

    async def list(self) -> list[ObjectInfo]:
        """List metadata for all live (non-deleted) objects."""
        result: list[ObjectInfo] = []
        for message in await self._all_meta_messages():
            info = ObjectInfo.from_dict(json.loads(message.data), bucket=self._bucket, revision=message.sequence)
            if not info.deleted:
                result.append(info)
        return result

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------

    async def _latest_info(self, name: str, *, include_deleted: bool) -> ObjectInfo | None:
        try:
            message = await self._broker.last_message(self._broker.meta_subject(name))
        except ObjectNotFoundError:
            return None
        info = ObjectInfo.from_dict(json.loads(message.data), bucket=self._bucket, revision=message.sequence)
        if info.deleted and not include_deleted:
            return None
        return info

    async def _all_meta_messages(self) -> list[StoredMessage]:
        subjects = getattr(self._broker, "meta_subjects", None)
        if subjects is None:
            raise BucketNotFoundError(
                f"broker {self._broker!r} cannot enumerate objects; meta_subjects() is required for list()"
            )
        messages: list[StoredMessage] = []
        for subject in await subjects():
            try:
                messages.append(await self._broker.last_message(subject))
            except ObjectNotFoundError:
                continue
        return sorted(messages, key=lambda message: message.sequence)

    @staticmethod
    def _as_reader(data: bytes | BinaryIO) -> BinaryIO:
        if isinstance(data, (bytes, bytearray, memoryview)):
            return io.BytesIO(bytes(data))
        read = getattr(data, "read", None)
        if read is None or not callable(read):
            raise TypeError("object store data must be bytes or a binary reader with read()")
        return data


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "ObjectInfo",
    "ObjectMeta",
    "ObjectResult",
    "ObjectStore",
    "StagedUpload",
    "UploadConflictError",
    "ObjectStoreError",
    "InvalidBucketNameError",
    "InvalidObjectNameError",
    "BucketNotFoundError",
    "ObjectNotFoundError",
    "ObjectAlreadyExistsError",
    "BadObjectMetaError",
    "DigestMismatchError",
]
