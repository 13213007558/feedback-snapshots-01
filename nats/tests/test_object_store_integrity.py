# Copyright 2026 The NATS Authors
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

"""
Server-free tests for the version-pinned, segment-accounted ObjectStore read
path.  The chunk subscription is faked so the integrity state machine can be
exercised deterministically (truncated streams, corrupt segments, extra
segments, missing terminal hints and streaming sinks) without a nats-server.
"""

from __future__ import annotations

import base64
import hashlib
import io

import pytest

from nats.js import api
from nats.js.errors import DigestMismatchError, ObjectIncompleteError
from nats.js.object_store import OBJ_DIGEST_TYPE, ObjectStore

CHUNK = 64
CONTENT = bytes((i * 37 + (i // CHUNK) * 11) & 0xFF for i in range(200))


def split_chunks(data: bytes, size: int = CHUNK) -> list[bytes]:
    return [data[i : i + size] for i in range(0, len(data), size)]


def make_info(
    content: bytes = CONTENT,
    chunk_size: int = CHUNK,
    *,
    digest: bytes | None = None,
) -> api.ObjectInfo:
    digest_bytes = hashlib.sha256(content).digest() if digest is None else digest
    return api.ObjectInfo(
        name="big",
        bucket="backup",
        nuid="NUIDVERSION123",
        size=len(content),
        chunks=(len(content) + chunk_size - 1) // chunk_size,
        digest=OBJ_DIGEST_TYPE + base64.urlsafe_b64encode(digest_bytes).decode(),
        options=api.ObjectMetaOptions(max_chunk_size=chunk_size),
    )


class FakeMetadata:
    def __init__(self, num_pending: int) -> None:
        self.num_pending = num_pending


class FakeMsg:
    def __init__(self, data: bytes, num_pending: int = 0) -> None:
        self.data = data
        self.metadata = FakeMetadata(num_pending)


class FakeIterator:
    def __init__(self, messages: list[FakeMsg]) -> None:
        self._messages = messages
        self.index = 0

    def __aiter__(self) -> "FakeIterator":
        return self

    async def __anext__(self) -> FakeMsg:
        if self.index >= len(self._messages):
            raise StopAsyncIteration
        msg = self._messages[self.index]
        self.index += 1
        return msg


class FakeSubscription:
    def __init__(self, messages: list[FakeMsg]) -> None:
        self._message_iterator = FakeIterator(messages)
        self.unsubscribed = 0

    async def unsubscribe(self, limit: int = 0) -> None:
        self.unsubscribed += 1


class FakeJS:
    def __init__(self, messages: list[FakeMsg]) -> None:
        self.messages = messages
        self.subscribe_calls: list[dict] = []
        self.subscriptions: list[FakeSubscription] = []

    async def subscribe(self, subject: str, stream: str | None = None, ordered_consumer: bool = False, **kwargs):
        self.subscribe_calls.append(
            {"subject": subject, "stream": stream, "ordered_consumer": ordered_consumer, "kwargs": kwargs}
        )
        sub = FakeSubscription(self.messages)
        self.subscriptions.append(sub)
        return sub


def make_store(messages: list[FakeMsg]) -> tuple[ObjectStore, FakeJS]:
    js = FakeJS(messages)
    return ObjectStore(name="backup", stream="OBJ_backup", js=js), js


def chunk_messages(chunks: list[bytes], *, last_pending: int = 0, other_pending: int = 7) -> list[FakeMsg]:
    messages = []
    for index, chunk in enumerate(chunks):
        pending = last_pending if index == len(chunks) - 1 else other_pending
        messages.append(FakeMsg(chunk, num_pending=pending))
    return messages


async def test_pinned_download_streams_segments_and_verifies() -> None:
    info = make_info()
    chunks = split_chunks(CONTENT)
    store, js = make_store(chunk_messages(chunks))

    sink = io.BytesIO()
    seen: list[tuple[int, bytes]] = []

    async def chunk_cb(index: int, chunk: bytes) -> None:
        seen.append((index, chunk))
        assert chunk == CONTENT[index * CHUNK : (index + 1) * CHUNK]

    result = await store.get("big", writeinto=sink, info=info, chunk_cb=chunk_cb)

    assert result.info is info
    assert result.data == b""
    assert sink.getvalue() == CONTENT
    assert [index for index, _ in seen] == list(range(len(chunks)))
    assert b"".join(chunk for _, chunk in seen) == CONTENT
    assert js.subscribe_calls[0]["stream"] == "OBJ_backup"
    assert js.subscribe_calls[0]["ordered_consumer"] is True
    assert info.nuid in js.subscribe_calls[0]["subject"]
    assert js.subscriptions[0].unsubscribed == 1


async def test_get_without_pinned_info_reads_latest_meta_and_buffers() -> None:
    info = make_info()
    chunks = split_chunks(CONTENT)
    store, _ = make_store(chunk_messages(chunks))

    async def fake_get_info(name: str, show_deleted: bool = False) -> api.ObjectInfo:
        assert name == "big"
        return info

    store.get_info = fake_get_info  # type: ignore[method-assign]

    result = await store.get("big")
    assert result.data == CONTENT
    assert result.info is info


async def test_truncated_segment_stream_raises_incomplete() -> None:
    info = make_info()
    all_chunks = split_chunks(CONTENT)
    # Only the first two of four promised segments ever arrive; the broker
    # reports end-of-pending on the last delivered segment.
    truncated = all_chunks[:2]
    store, js = make_store(chunk_messages(truncated, last_pending=0))

    with pytest.raises(ObjectIncompleteError, match="segments received 2 but meta promises 4"):
        await store.get("big", info=info)

    assert js.subscriptions[0].unsubscribed == 1


async def test_same_length_wrong_version_splice_raises_digest_mismatch() -> None:
    # A second 200-byte version with the same chunk count/size: accounting is
    # perfect but the bytes belong to a different selected version.
    other = bytes((b ^ 0x5A) for b in CONTENT)
    info = make_info(CONTENT)
    spliced_chunks = split_chunks(other)
    store, _ = make_store(chunk_messages(spliced_chunks))

    with pytest.raises(DigestMismatchError, match="digest does not match the selected version"):
        await store.get("big", info=info)


async def test_corrupt_segment_with_full_accounting_raises_digest_mismatch() -> None:
    info = make_info()
    chunks = split_chunks(CONTENT)
    corrupt = bytearray(chunks[1])
    corrupt[0] ^= 0xFF
    chunks[1] = bytes(corrupt)
    store, _ = make_store(chunk_messages(chunks))

    with pytest.raises(DigestMismatchError):
        await store.get("big", info=info)


async def test_extra_segment_beyond_promise_raises_incomplete() -> None:
    info = make_info(CONTENT)
    chunks = split_chunks(CONTENT)
    chunks.append(b"extra-segment-bytes")
    store, _ = make_store(chunk_messages(chunks))

    with pytest.raises(ObjectIncompleteError, match="unexpected segment 4"):
        await store.get("big", info=info)


async def test_boundary_violation_raises_incomplete() -> None:
    info = make_info(CONTENT, chunk_size=64)
    chunks = split_chunks(CONTENT)
    # Replace the first full segment with an over-long segment.
    chunks[0] = CONTENT[: CHUNK + 1]
    store, _ = make_store(chunk_messages(chunks))

    with pytest.raises(ObjectIncompleteError, match="larger than the promised"):
        await store.get("big", info=info)


async def test_completion_does_not_depend_on_pending_hint() -> None:
    info = make_info()
    chunks = split_chunks(CONTENT)
    # Every message carries a non-zero pending counter and the iterator simply
    # exhausts after the final segment (e.g. metadata cannot be parsed).
    messages = [FakeMsg(chunk, num_pending=3) for chunk in chunks]
    store, _ = make_store(messages)

    result = await store.get("big", info=info)
    assert result.data == CONTENT


async def test_chunk_callback_exception_aborts_and_releases_subscription() -> None:
    info = make_info()
    chunks = split_chunks(CONTENT)
    store, js = make_store(chunk_messages(chunks))

    async def bad_cb(index: int, chunk: bytes) -> None:
        raise RuntimeError("segment verification failed")

    with pytest.raises(RuntimeError, match="segment verification failed"):
        await store.get("big", writeinto=io.BytesIO(), info=info, chunk_cb=bad_cb)

    assert js.subscriptions[0].unsubscribed == 1


async def test_empty_object_returns_without_subscribing() -> None:
    info = api.ObjectInfo(
        name="empty",
        bucket="backup",
        nuid="NUIDEMPTY",
        size=0,
        chunks=0,
        digest="",
        options=api.ObjectMetaOptions(max_chunk_size=CHUNK),
    )
    store, js = make_store([])
    result = await store.get("empty", info=info)
    assert result.data == b""
    assert js.subscribe_calls == []


async def test_streaming_24m_keeps_python_heap_bounded(tmp_path) -> None:
    # A full 24 MiB object in 128 KiB segments driven through the real
    # _read_object_chunks path with a file sink.  The download must stream:
    # Python's traced peak growth stays far below the 12 MiB extra-RSS budget
    # instead of accumulating the whole object in the process.
    import tracemalloc

    big_chunk = 128 * 1024
    total = 24 * 1024 * 1024
    seed = 0xB19

    def pattern(offset: int) -> int:
        return (offset * 31 + (offset // big_chunk) * 17 + seed * 101) & 0xFF

    chunks = [bytes(pattern(i) for i in range(start, start + big_chunk)) for start in range(0, total, big_chunk)]
    digest = hashlib.sha256(b"".join(chunks)).digest()
    info = api.ObjectInfo(
        name="crossing-24m",
        bucket="backup",
        nuid="NUIDBIG24M",
        size=total,
        chunks=len(chunks),
        digest=OBJ_DIGEST_TYPE + base64.urlsafe_b64encode(digest).decode(),
        options=api.ObjectMetaOptions(max_chunk_size=big_chunk),
    )
    store, _ = make_store(chunk_messages(chunks, last_pending=0))
    out = tmp_path / "big-24m.bin"

    tracemalloc.start(25)
    try:
        with open(out, "wb") as sink:
            result = await store.get("crossing-24m", writeinto=sink, info=info)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert result.data == b""
    assert out.stat().st_size == total
    assert peak < 12 * 1024 * 1024, f"streaming path traced peak {peak} exceeds 12 MiB"
    # The chunk-sized transient buffers are the dominant expected allocation.
    assert peak < 4 * 1024 * 1024, f"streaming path traced peak {peak} unexpectedly large"
