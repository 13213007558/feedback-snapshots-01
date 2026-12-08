# Copyright 2021-2023 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

import asyncio
import base64
import inspect
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import TYPE_CHECKING, Awaitable, Callable, List, Optional, Union

import nats.errors
from nats.js import api
from nats.js.errors import (
    BadObjectMetaError,
    DigestMismatchError,
    LinkIsABucketError,
    NotFoundError,
    ObjectAlreadyExists,
    ObjectDeletedError,
    ObjectIncompleteError,
    ObjectNotFoundError,
)
from nats.js.kv import MSG_ROLLUP_SUBJECT, StopIterSentinel

VALID_BUCKET_RE = re.compile(r"^[a-zA-Z0-9_-]+$")
VALID_KEY_RE = re.compile(r"^[-/_=\.a-zA-Z0-9]+$")

if TYPE_CHECKING:
    from nats.js import JetStreamContext

OBJ_STREAM_TEMPLATE = "OBJ_{bucket}"
OBJ_ALL_CHUNKS_PRE_TEMPLATE = "$O.{bucket}.C.>"
OBJ_ALL_META_PRE_TEMPLATE = "$O.{bucket}.M.>"
OBJ_CHUNKS_PRE_TEMPLATE = "$O.{bucket}.C.{obj}"
OBJ_META_PRE_TEMPLATE = "$O.{bucket}.M.{obj}"
OBJ_DEFAULT_CHUNK_SIZE = 128 * 1024  # 128k
OBJ_DIGEST_TYPE = "SHA-256="
OBJ_DIGEST_TEMPLATE = OBJ_DIGEST_TYPE + "{digest}"


class ObjectStore:
    """
    ObjectStore uses the JetStream ObjectStore functionality.

    ::
    """

    @dataclass
    class ObjectResult:
        """
        ObjectResult is the result returned from the ObjectStore in JetStream.
        """

        info: api.ObjectInfo
        data: Optional[bytes] = bytes()

    @dataclass(frozen=True)
    class ObjectStoreStatus:
        """
        ObjectStoreStatus is the status of a ObjectStore bucket.
        """

        stream_info: api.StreamInfo
        bucket: str

        @property
        def description(self) -> Optional[str]:
            """
            description is the description supplied when creating the bucket.
            """
            return self.stream_info.config.description

        @property
        def ttl(self) -> Optional[float]:
            """
            ttl returns the max age in seconds.
            """
            if self.stream_info.config.max_age is None:
                return None
            return self.stream_info.config.max_age

        @property
        def storage_type(self) -> Optional[api.StorageType]:
            """
            storage indicates the underlying JetStream storage technology used to store data.
            """
            return self.stream_info.config.storage

        @property
        def replicas(self) -> Optional[int]:
            """
            replicas indicates how many storage replicas are kept for the data in the bucket.
            """
            return self.stream_info.config.num_replicas

        @property
        def sealed(self) -> bool:
            """
            sealed indicates the stream is sealed and cannot be modified in any way.
            """
            return self.stream_info.config.sealed

        @property
        def size(self) -> int:
            """
            size is the combined size of all data in the bucket including metadata, in bytes.
            """
            return self.stream_info.state.bytes

    def __init__(
        self,
        name: str,
        stream: str,
        js: "JetStreamContext",
    ) -> None:
        self._name = name
        self._stream = stream
        self._js = js

    async def get_info(
        self,
        name: str,
        show_deleted: Optional[bool] = False,
    ) -> api.ObjectInfo:
        """
        get_info will retrieve the current information for the object.
        """
        obj = name

        meta = OBJ_META_PRE_TEMPLATE.format(
            bucket=self._name,
            obj=base64.urlsafe_b64encode(bytes(obj, "utf-8")).decode(),
        )
        stream = OBJ_STREAM_TEMPLATE.format(bucket=self._name)

        msg = None
        try:
            msg = await self._js.get_last_msg(stream, meta)
        except NotFoundError:
            raise ObjectNotFoundError

        data = None
        if msg.data:
            data = msg.data

        try:
            info = api.ObjectInfo.from_response(json.loads(data))
        except Exception as e:
            raise BadObjectMetaError from e

        if (not show_deleted) and info.deleted:
            raise ObjectNotFoundError

        # TODO: Uncomment below when time is added to RawStreamMsg.
        # info.mtime = m.time

        return info

    async def get(
        self,
        name: str,
        writeinto: Optional[io.BufferedIOBase] = None,
        show_deleted: Optional[bool] = False,
        *,
        info: Optional[api.ObjectInfo] = None,
        chunk_cb: Optional[Callable[[int, bytes], Union[None, Awaitable[None]]]] = None,
    ) -> ObjectResult:
        """
        get will pull the object from the underlying stream.

        The meta and the chunks are read from different JetStream subjects at
        different times, so the version selected for a download has to be
        pinned explicitly.  When ``info`` is omitted the latest meta for
        ``name`` is fetched here and becomes the immutable promise for the
        whole transfer.  When ``info`` is supplied (for example an
        :class:`api.ObjectInfo` captured with :meth:`get_info` before a
        cluster/domain cutover), the download is bound to that exact version:
        its ``nuid`` selects the chunk subject and its ``size``, ``chunks`` and
        ``digest`` are the segment accounting the received data is checked
        against.  A long download opened before a reload therefore keeps
        reading the version it selected, while a download started afterwards
        resolves and promises the version current at its own start.

        Every segment is accounted for (count, total size and per-segment
        boundaries when the meta is self-consistent) and the SHA-256 digest is
        verified once the chunk stream ends, whatever the reason the iterator
        stopped.  A missing, extra, truncated or corrupt segment raises
        :class:`~nats.js.errors.ObjectIncompleteError` or
        :class:`~nats.js.errors.DigestMismatchError`; partial bytes are never
        returned as a complete object.

        ``chunk_cb`` is invoked as ``chunk_cb(index, chunk)`` for every
        received segment after its shape is validated and before it is
        written/hashed; it may be a coroutine.  Raising inside the callback
        aborts the download.

        When ``writeinto`` is given the chunks are streamed into it with only
        one segment buffered at a time, so peak memory stays bounded by the
        chunk size instead of the object size.
        """
        if info is None:
            info = await self.get_info(name, show_deleted)
        elif info.deleted and not show_deleted:
            raise ObjectNotFoundError

        if info.nuid is None or info.nuid == "":
            raise BadObjectMetaError

        # Check for object links.If single objects we do a pass through.
        if info.is_link():
            if info.options.link.name is None or info.options.link.name == "":
                raise LinkIsABucketError
            lobs = await self._js.object_store(info.options.link.bucket)
            return await lobs.get(info.options.link.name)

        result = self.ObjectResult(info=info)

        if info.size == 0:
            return result

        return await self._read_object_chunks(
            info,
            result=result,
            writeinto=writeinto,
            chunk_cb=chunk_cb,
        )

    @staticmethod
    def _digest_bytes(info: api.ObjectInfo) -> bytes:
        digest_str = (info.digest or "").replace(OBJ_DIGEST_TYPE, "").replace(OBJ_DIGEST_TYPE.upper(), "")
        try:
            return base64.urlsafe_b64decode(digest_str)
        except Exception as e:
            raise BadObjectMetaError(f"invalid object digest for '{info.name}'") from e

    @staticmethod
    def _promised_chunk_size(info: api.ObjectInfo) -> Optional[int]:
        if info.options is not None and info.options.max_chunk_size:
            return int(info.options.max_chunk_size)
        return None

    def _verify_object_download(
        self,
        info: api.ObjectInfo,
        received_chunks: int,
        received_bytes: int,
        actual_digest: bytes,
    ) -> None:
        # Segment accounting is checked first: a missing, extra or truncated
        # segment is a failed transfer and must never be presented as the
        # promised object, even if the stream ended "normally".
        problems: List[str] = []
        if info.chunks is not None and received_chunks != info.chunks:
            problems.append(f"segments received {received_chunks} but meta promises {info.chunks}")
        if info.size is not None and received_bytes != info.size:
            problems.append(f"bytes received {received_bytes} but meta promises {info.size}")
        if problems:
            raise ObjectIncompleteError(f"object '{info.name}' download is incomplete: " + "; ".join(problems))

        # With every promised segment accounted for, the digest is the
        # conclusive check that the assembled bytes are exactly the selected
        # version (a splice between same-size versions keeps the length right
        # but changes the hash).
        expected_digest = self._digest_bytes(info)
        if actual_digest != expected_digest:
            actual = OBJ_DIGEST_TEMPLATE.format(digest=base64.urlsafe_b64encode(actual_digest).decode())
            raise DigestMismatchError(
                f"object '{info.name}' digest does not match the selected version "
                f"(expected {info.digest}, received {actual})"
            )

    async def _read_object_chunks(
        self,
        info: api.ObjectInfo,
        *,
        result: ObjectResult,
        writeinto: Optional[io.BufferedIOBase],
        chunk_cb: Optional[Callable[[int, bytes], Union[None, Awaitable[None]]]],
    ) -> ObjectResult:
        chunk_subj = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=self._name, obj=info.nuid)
        # Bind to the backing stream by name: a mirrored bucket's stream binds
        # no subjects, so looking the stream up by subject would fail with
        # NotFoundError (see #505).
        sub = await self._js.subscribe(
            subject=chunk_subj,
            stream=self._stream,
            ordered_consumer=True,
        )

        hasher = sha256()
        max_chunk_size = self._promised_chunk_size(info)
        # Exact per-segment boundaries can only be enforced when the meta is
        # internally consistent with fixed-size chunking (this client and the
        # official ObjectStore writers fill segments to max_chunk_size).
        enforce_boundaries = False
        if (
            max_chunk_size
            and info.chunks
            and info.size
            and info.chunks > 0
            and info.size > 0
            and (info.size + max_chunk_size - 1) // max_chunk_size == info.chunks
        ):
            enforce_boundaries = True

        executor = None
        executor_fn = None
        if writeinto:
            executor = asyncio.get_running_loop().run_in_executor
            if hasattr(writeinto, "buffer"):
                executor_fn = writeinto.buffer.write
            else:
                executor_fn = writeinto.write

        # Without a sink the chunks are still collected to return as bytes,
        # but a caller that needs bounded memory passes writeinto/chunk_cb.
        chunks: Optional[List[bytes]] = [] if writeinto is None else None
        received_chunks = 0
        received_bytes = 0

        try:
            async for msg in sub._message_iterator:
                chunk = msg.data
                index = received_chunks

                if not chunk:
                    raise ObjectIncompleteError(f"object '{info.name}' segment {index} is empty")
                if max_chunk_size and len(chunk) > max_chunk_size:
                    raise ObjectIncompleteError(
                        f"object '{info.name}' segment {index} is {len(chunk)} bytes, "
                        f"larger than the promised {max_chunk_size}-byte segment"
                    )
                if enforce_boundaries and info.chunks is not None and info.size is not None:
                    if index >= info.chunks:
                        raise ObjectIncompleteError(
                            f"object '{info.name}' received unexpected segment {index} "
                            f"(meta promises {info.chunks})"
                        )
                    if index < info.chunks - 1:
                        expected_length = max_chunk_size
                    else:
                        expected_length = info.size - (info.chunks - 1) * max_chunk_size
                    if len(chunk) != expected_length:
                        raise ObjectIncompleteError(
                            f"object '{info.name}' segment {index} length {len(chunk)} does not "
                            f"match the promised boundary {expected_length}"
                        )

                if chunk_cb is not None:
                    callback_result = chunk_cb(index, chunk)
                    if inspect.isawaitable(callback_result):
                        await callback_result

                hasher.update(chunk)
                if executor is not None:
                    await executor(None, executor_fn, chunk)
                else:
                    chunks.append(chunk)

                received_chunks += 1
                received_bytes += len(chunk)

                # The ACK metadata pending counter is the server's end-of-stream
                # hint.  It is only used to stop early; the accounting and
                # digest verification below are authoritative.
                try:
                    if msg.metadata.num_pending == 0:
                        break
                except Exception:
                    pass
        finally:
            # Always release the ephemeral ordered consumer subscription, also
            # when verification or the callback raised.  A closed/reconnecting
            # connection makes unsubscribe unavailable; the server-side
            # ephemeral consumer expires on its own inactive threshold.
            try:
                await sub.unsubscribe()
            except Exception:
                pass

        self._verify_object_download(info, received_chunks, received_bytes, hasher.digest())

        if chunks is not None:
            result.data = b"".join(chunks)
        return result

    async def put(
        self,
        name: str,
        data: Union[str, bytes, io.BufferedIOBase],
        meta: Optional[api.ObjectMeta] = None,
    ) -> api.ObjectInfo:
        """
        put will place the contents from the reader into this object-store.
        """
        if meta is None:
            meta = api.ObjectMeta(name=name)
        elif len(name) > 0:
            meta.name = name

        if meta.options is None:
            meta.options = api.ObjectMetaOptions(
                max_chunk_size=OBJ_DEFAULT_CHUNK_SIZE,
            )

        obj = meta.name
        einfo = None

        # Create the new nuid so chunks go on a new subject if the name is reused.
        newnuid = self._js._nc._nuid.next()

        # Create a random subject prefixed with the object stream name.
        chunk_subj = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=self._name, obj=newnuid.decode())

        # Grab existing meta info (einfo). Ok to be found or not found, any other error is a problem.
        # Chunks on the old nuid can be cleaned up at the end.
        try:
            einfo = await self.get_info(meta.name)
        except NotFoundError:
            pass

        # Normalize based on type but treat all as readers.
        executor = None
        if isinstance(data, str):
            data = io.BytesIO(data.encode())
        elif isinstance(data, bytes):
            data = io.BytesIO(data)
        elif hasattr(data, "readinto") or isinstance(data, io.BufferedIOBase):
            # Need to delegate to a threaded executor to avoid blocking.
            executor = asyncio.get_running_loop().run_in_executor
        elif hasattr(data, "buffer") or isinstance(data, io.TextIOWrapper):
            data = data.buffer
        else:
            raise TypeError("nats: invalid type for object store")

        info = api.ObjectInfo(
            name=meta.name,
            description=meta.description,
            headers=meta.headers,
            options=meta.options,
            bucket=self._name,
            nuid=newnuid.decode(),
            size=0,
            chunks=0,
            mtime=datetime.now(timezone.utc).isoformat(),
        )
        h = sha256()
        chunk = bytearray(meta.options.max_chunk_size)
        sent = 0
        total = 0

        while True:
            try:
                n = None
                if executor:
                    n = await executor(None, data.readinto, chunk)
                else:
                    n = data.readinto(chunk)

                if n == 0:
                    break
                payload = chunk[:n]
                h.update(payload)
                await self._js.publish(chunk_subj, payload)
                sent += 1
                total += n
            except Exception as err:
                await self._js.purge_stream(self._stream, subject=chunk_subj)
                raise err

        sha = h.digest()
        info.size = total
        info.chunks = sent
        info.digest = OBJ_DIGEST_TEMPLATE.format(digest=base64.urlsafe_b64encode(sha).decode())

        # Prepare the meta message.
        meta_subj = OBJ_META_PRE_TEMPLATE.format(
            bucket=self._name,
            obj=base64.urlsafe_b64encode(bytes(obj, "utf-8")).decode(),
        )
        # Publish the meta message.
        try:
            await self._js.publish(
                meta_subj,
                json.dumps(info.as_dict()).encode(),
                headers={api.Header.ROLLUP: MSG_ROLLUP_SUBJECT},
            )
        except Exception as err:
            await self._js.purge_stream(self._stream, subject=chunk_subj)
            raise err

        # NOTE: This time is not actually the correct time.
        info.mtime = datetime.now(timezone.utc).isoformat()

        # Delete any original chunks.
        if einfo is not None and not einfo.deleted:
            chunk_subj = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=self._name, obj=einfo.nuid)
            await self._js.purge_stream(self._stream, subject=chunk_subj)

        return info

    async def status(self) -> ObjectStoreStatus:
        """
        status retrieves runtime status about a bucket.
        """
        info = await self._js.stream_info(self._stream)
        status = self.ObjectStoreStatus(stream_info=info, bucket=self._name)
        return status

    async def seal(self):
        """
        seal will seal the object store, no further modifications will be allowed.
        """
        info = await self._js.stream_info(self._stream)
        config = info.config
        config.sealed = True
        await self._js.update_stream(config)

    async def update_meta(
        self,
        name: str,
        meta: api.ObjectMeta,
    ):
        """
        update_meta will place the contents from the reader into this object-store.
        """
        info = None
        try:
            info = await self.get_info(name)
        except ObjectNotFoundError:
            raise ObjectDeletedError

        # Can change it only if it has been deleted.
        if name != meta.name:
            einfo = await self.get_info(name, show_deleted=True)
            if not einfo.deleted:
                raise ObjectAlreadyExists

        info.name = meta.name
        info.description = meta.description
        info.headers = meta.headers

        # Prepare the meta message.
        meta_subj = OBJ_META_PRE_TEMPLATE.format(
            bucket=self._name,
            obj=base64.urlsafe_b64encode(bytes(name, "utf-8")).decode(),
        )
        # Publish the meta message.
        try:
            await self._js.publish(
                meta_subj,
                json.dumps(info.as_dict()).encode(),
                headers={api.Header.ROLLUP: MSG_ROLLUP_SUBJECT},
            )
        except Exception as err:
            raise err

        # If the name changed, then need to store the meta under the new name.
        if name != meta.name:
            # TODO: purge the stream
            await self._js.purge_stream(self._stream, subject=meta_subj)

    class ObjectWatcher:
        STOP_ITER = StopIterSentinel()

        def __init__(self, js):
            self._js = js
            self._updates: asyncio.Queue[Union[api.ObjectInfo, None, StopIterSentinel]] = asyncio.Queue(maxsize=256)
            self._sub = None
            self._pending: Optional[int] = None

            # init done means that the nil marker has been sent,
            # once this is sent it won't be sent anymore.
            self._init_done = False

        async def stop(self):
            """
            stop will stop this watcher.
            """
            await self._sub.unsubscribe()

        async def updates(self, timeout=5.0):
            """
            updates fetches the next update from a watcher.
            """
            try:
                return await asyncio.wait_for(self._updates.get(), timeout)
            except asyncio.TimeoutError:
                raise nats.errors.TimeoutError

        def __aiter__(self):
            return self

        async def __anext__(self):
            while True:
                entry = await self._updates.get()

                if isinstance(entry, StopIterSentinel):
                    raise StopAsyncIteration
                return entry

    async def watch(
        self,
        ignore_deletes=False,
        include_history=False,
        meta_only=False,
        updates_only=False,
    ) -> ObjectWatcher:
        """
        watch for changes in the underlying store and receive meta information updates.

        :param ignore_deletes: Whether to ignore deleted objects in the updates
        :param include_history: Whether to include historical values
        :param meta_only: Whether to only receive metadata
        :param updates_only: Whether to only receive updates after the current state
        :return: An ObjectWatcher instance
        """
        all_meta = OBJ_ALL_META_PRE_TEMPLATE.format(
            bucket=self._name,
        )
        watcher = ObjectStore.ObjectWatcher(self)

        async def watch_updates(msg):
            meta = msg.metadata
            info = api.ObjectInfo.from_response(json.loads(msg.data))

            if (not ignore_deletes) or (not info.deleted):
                await watcher._updates.put(info)

            # When there are no more updates send an empty marker
            # to signal that it is done, this will unblock iterators
            # Only send None marker when not in updates_only mode
            if (not watcher._init_done) and meta.num_pending == 0 and not updates_only:
                watcher._init_done = True
                await watcher._updates.put(None)

        try:
            await self._js.get_last_msg(self._stream, all_meta)
        except NotFoundError:
            watcher._init_done = True
            if not updates_only:
                await watcher._updates.put(None)

        deliver_policy = None
        if updates_only:
            deliver_policy = api.DeliverPolicy.NEW
        elif not include_history:
            deliver_policy = api.DeliverPolicy.LAST_PER_SUBJECT

        watcher._sub = await self._js.subscribe(
            all_meta,
            stream=self._stream,
            cb=watch_updates,
            ordered_consumer=True,
            deliver_policy=deliver_policy,
        )
        await asyncio.sleep(0)

        return watcher

    async def delete(self, name: str) -> ObjectResult:
        """
        delete will delete the object.
        """
        obj = name

        # Grab meta info.
        info = await self.get_info(obj)

        if info.nuid is None or info.nuid == "":
            raise BadObjectMetaError

        # Purge chunks for the object.
        chunk_subj = OBJ_CHUNKS_PRE_TEMPLATE.format(bucket=self._name, obj=info.nuid)

        # Reset meta values.
        info.deleted = True
        info.size = 0
        info.chunks = 0
        info.digest = ""
        info.mtime = ""

        # Prepare the meta message.
        meta_subj = OBJ_META_PRE_TEMPLATE.format(
            bucket=self._name,
            obj=base64.urlsafe_b64encode(bytes(obj, "utf-8")).decode(),
        )
        # Publish the meta message.
        try:
            await self._js.publish(
                meta_subj,
                json.dumps(info.as_dict()).encode(),
                headers={api.Header.ROLLUP: MSG_ROLLUP_SUBJECT},
            )
        finally:
            await self._js.purge_stream(self._stream, subject=chunk_subj)

    async def list(
        self,
        ignore_deletes=False,
    ) -> List[api.ObjectInfo]:
        """
        list will list all the objects in this store.
        """
        watcher = await self.watch(ignore_deletes=ignore_deletes)
        entries = []

        async for entry in watcher:
            # None entry is used to signal that there is no more info.
            if not entry:
                break
            entries.append(entry)

        await watcher.stop()

        if not entries:
            raise NotFoundError

        return entries
