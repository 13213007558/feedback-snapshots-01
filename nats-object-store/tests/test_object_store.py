"""Object store tests against the in-memory fake broker.

The fake allocates a distinguishable segment to every normal upload, so the
acceptance checks can assert on both final read-back content and which
segments (staged data) were retained or cleaned up.
"""

from __future__ import annotations

import io

import pytest

from nats.object_store import (
    DEFAULT_CHUNK_SIZE,
    DigestMismatchError,
    InvalidObjectNameError,
    ObjectAlreadyExistsError,
    ObjectInfo,
    ObjectStore,
    UploadConflictError,
)
from nats.object_store.broker import FakeBroker
from nats.object_store.bucket import fake_broker, fake_object_store
from nats.object_store.errors import InvalidBucketNameError, ObjectNotFoundError


@pytest.fixture
def broker() -> FakeBroker:
    return fake_broker("TRUST")


@pytest.fixture
def store(broker: FakeBroker) -> ObjectStore:
    return ObjectStore("TRUST", broker)


async def test_put_then_get_roundtrip(store: ObjectStore, broker: FakeBroker):
    payload = b"allowlist-v1" * 100

    info = await store.put("config/trust.json", payload)

    assert info.name == "config/trust.json"
    assert info.size == len(payload)
    assert info.revision > 0
    result = await store.get("config/trust.json")
    assert result.data == payload
    assert result.info.digest == info.digest

    # One segment exists and retains every chunk of the committed version.
    segments = broker.segments()
    assert len(segments) == 1
    assert segments[0].messages == info.chunks
    assert segments[0].bytes == len(payload)


async def test_chunks_use_distinguishable_segments(store: ObjectStore, broker: FakeBroker):
    first = await store.put("a", b"one")
    second = await store.put("b", b"two")

    assert first.nuid != second.nuid
    subjects = {segment.subject for segment in broker.segments()}
    assert broker.chunk_subject(first.nuid) in subjects
    assert broker.chunk_subject(second.nuid) in subjects


async def test_stage_does_not_change_visible_version(store: ObjectStore, broker: FakeBroker):
    committed = await store.put("config/trust.json", b'{"version":1}')

    staged = await store.stage("config/trust.json", b'{"version":2}')

    # The rewrite is staged but the visible object is still the old version.
    current = await store.get("config/trust.json")
    assert current.data == b'{"version":1}'
    assert current.info.nuid == committed.nuid

    # Both segments are retained while the switch is pending.
    assert broker.segment_for(committed.nuid).messages == committed.chunks
    assert broker.segment_for(staged.segment).messages == staged.chunks

    info = await staged.commit()
    switched = await store.get("config/trust.json")
    assert switched.data == b'{"version":2}'
    assert switched.info.nuid == info.nuid


async def test_commit_replaces_and_cleans_previous_segment(store: ObjectStore, broker: FakeBroker):
    first = await store.put("config/trust.json", b"v1-data")
    staged = await store.stage("config/trust.json", b"v2-data-much-longer")
    await staged.commit()

    assert broker.segment_for(first.nuid).messages == 0
    assert broker.segment_for(staged.segment).messages == staged.chunks
    assert (await store.get("config/trust.json")).data == b"v2-data-much-longer"


async def test_expected_revision_zero_conflicts_when_version_exists(store: ObjectStore, broker: FakeBroker):
    await store.put("config/trust.json", b"v1")
    staged = await store.stage("config/trust.json", b"v2")

    with pytest.raises(UploadConflictError):
        await staged.commit(expected_revision=0)

    # Old approval against a now-taken name: its uncommitted data is purged.
    assert broker.segment_for(staged.segment).messages == 0
    # The live version is untouched.
    assert (await store.get("config/trust.json")).data == b"v1"
    # A conflicted upload cannot be committed twice.
    with pytest.raises(Exception):
        await staged.commit()


async def test_expected_revision_detects_newer_same_name_version(store: ObjectStore, broker: FakeBroker):
    first = await store.put("config/trust.json", b"v1")

    # An old approval stages its rewrite against revision 1...
    stale = await store.stage("config/trust.json", b"stale-rewrite")
    # ...meanwhile a newer version of the same object is committed first.
    newer = await (await store.stage("config/trust.json", b"fresh-rewrite")).commit()
    assert newer.revision != first.revision

    with pytest.raises(UploadConflictError):
        await stale.commit(expected_revision=first.revision)

    # The stale segment is cleaned up; only the newest segment retains data.
    assert broker.segment_for(stale.segment).messages == 0
    assert broker.segment_for(newer.nuid).messages == newer.chunks
    assert (await store.get("config/trust.json")).data == b"fresh-rewrite"


async def test_expected_revision_matching_revision_commits(store: ObjectStore):
    first = await store.put("config/trust.json", b"v1")
    staged = await store.stage("config/trust.json", b"v2")

    info = await staged.commit(expected_revision=first.revision)
    assert (await store.get("config/trust.json")).data == b"v2"
    assert info.revision > first.revision


async def test_abort_purges_staged_segment(store: ObjectStore, broker: FakeBroker):
    current = await store.put("config/trust.json", b"v1")
    staged = await store.stage("config/trust.json", b"v2")

    await staged.abort()
    assert broker.segment_for(staged.segment).messages == 0
    assert broker.segment_for(current.nuid).messages == current.chunks
    assert (await store.get("config/trust.json")).data == b"v1"


async def test_failed_stage_cleans_its_own_segment(store: ObjectStore, broker: FakeBroker, monkeypatch):
    async def fail(subject, data, *, headers=None):
        raise RuntimeError("broker rejected chunk")

    monkeypatch.setattr(broker, "publish", fail)
    with pytest.raises(RuntimeError):
        await store.stage("config/trust.json", b"never-committed")

    # The segment was allocated but every chunk on it was purged on failure.
    assert all(segment.messages == 0 for segment in broker.segments())


async def test_create_only_succeeds_when_absent(store: ObjectStore):
    info = await store.create("config/trust.json", b"v1")
    assert info.size == 2

    with pytest.raises(ObjectAlreadyExistsError):
        await store.create("config/trust.json", b"v2")
    assert (await store.get("config/trust.json")).data == b"v1"


async def test_create_can_revive_deleted_name(store: ObjectStore, broker: FakeBroker):
    first = await store.create("config/trust.json", b"v1")
    await store.delete("config/trust.json")

    revived = await store.create("config/trust.json", b"v2-again")
    result = await store.get("config/trust.json")
    assert result.data == b"v2-again"
    assert result.info.nuid == revived.nuid
    assert broker.segment_for(first.nuid).messages == 0
    assert broker.segment_for(revived.nuid).messages == revived.chunks


async def test_delete_purges_data_and_hides_object(store: ObjectStore, broker: FakeBroker):
    info = await store.put("config/trust.json", b"doomed")
    await store.delete("config/trust.json")

    with pytest.raises(ObjectNotFoundError):
        await store.get("config/trust.json")
    assert broker.segment_for(info.nuid).messages == 0


async def test_list_and_empty_object(store: ObjectStore):
    await store.put("a", b"")
    await store.put("b", b"data")
    await store.put("c", b"gone")
    await store.delete("c")

    names = {info.name for info in await store.list()}
    assert names == {"a", "b"}

    empty = await store.get("a")
    assert empty.data == b""
    assert empty.info.size == 0
    assert empty.info.chunks == 0


async def test_chunking_and_reader_input(store: ObjectStore, broker: FakeBroker):
    payload = bytes(range(256)) * 40  # 10 KiB
    info = await store.put("blob", io.BytesIO(payload))

    assert info.chunks == (len(payload) + DEFAULT_CHUNK_SIZE - 1) // DEFAULT_CHUNK_SIZE
    result = await store.get("blob")
    assert result.data == payload
    assert broker.segment_for(info.nuid).messages == 1


async def test_digest_mismatch_is_detected(store: ObjectStore, broker: FakeBroker):
    info = await store.put("blob", b"original")
    # Tamper with the stored chunk outside the object store API.
    messages = await broker.subject_messages(broker.chunk_subject(info.nuid))
    messages[0].data = b"tampered!!"

    with pytest.raises(DigestMismatchError):
        await store.get("blob")


async def test_invalid_names_and_bucket():
    with pytest.raises(InvalidObjectNameError):
        await fake_object_store("TRUST").put(".bad", b"x")
    with pytest.raises(InvalidBucketNameError):
        fake_object_store("bad bucket!")


async def test_interleaved_staged_uploads_acceptance():
    """End-to-end acceptance: two local uploads interleaved stage by stage.

    The configuration trust list is rewritten twice. Each upload is a normal
    upload that receives its own distinguishable segment. Upload A is the
    earlier approval (revision 1), upload B lands first, and when A finally
    commits against its expected revision the broker rejects the stale switch
    and A's uncommitted segment is cleaned up. Acceptance is decided by the
    final read-back content and per-segment retention.
    """
    broker = fake_broker("TRUST")
    store = ObjectStore("TRUST", broker)

    initial = await store.put("config/trust.json", b'{"rev":0}')

    # Both rewrites are staged before either commits: interleaved phases.
    upload_a = await store.stage("config/trust.json", b'{"rev":1,"by":"A"}')
    upload_b = await store.stage("config/trust.json", b'{"rev":2,"by":"B"}')

    assert upload_a.segment != upload_b.segment
    staged_segments = broker.segments()
    assert len(staged_segments) == 3  # initial + A + B
    assert all(segment.messages > 0 for segment in staged_segments)

    # B switches the visible version first (no revision guard).
    committed_b = await upload_b.commit()

    # A still believes it is rewriting revision 1 of the same name.
    with pytest.raises(UploadConflictError):
        await upload_a.commit(expected_revision=initial.revision)

    # Final read-back: B's content is what the bucket serves.
    result = await store.get("config/trust.json")
    assert result.data == b'{"rev":2,"by":"B"}'
    assert result.info.nuid == committed_b.nuid

    # Segment retention: initial and stale A segments are purged; B survives.
    assert broker.segment_for(initial.nuid).messages == 0
    assert broker.segment_for(upload_a.segment).messages == 0
    retained = broker.segment_for(committed_b.nuid)
    assert retained.messages == committed_b.chunks
    assert retained.bytes == len(b'{"rev":2,"by":"B"}')

    # Only one segment still holds live chunk data.
    live = [segment for segment in broker.segments() if segment.messages > 0]
    assert len(live) == 1
    assert live[0].segment == committed_b.nuid

    # The bucket lists exactly one live object.
    infos = await store.list()
    assert len(infos) == 1
    assert isinstance(infos[0], ObjectInfo)
