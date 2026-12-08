"""Real NATS JetStream KV adapter for the migration Backend protocol.

Maps one JetStream KV bucket (on one broker/domain) onto the narrow interface
the migration logic uses, so the exact :class:`~kv_migration.client.MigrationKV`
and :class:`~kv_migration.watcher.MirrorWatcher` code proven against the
in-memory domains runs unchanged against two real brokers.

Native NATS compare-and-swap failures (``KeyWrongLastSequenceError``) become
:class:`RevisionConflict`; connectivity/timeout problems become
:class:`BackendUnavailable`. Logical-version semantics live entirely in the
envelope, which is why two buckets that independently reuse revision numbers
remain safe.
"""

from __future__ import annotations

from collections.abc import AsyncIterator

import nats
from kv_migration.backends.base import (
    BackendUnavailable,
    RawEntry,
    RevisionConflict,
)
from nats.js import errors as js_errors

KV_PUT = None  # NATS marks only deletes; absence of KV-Operation means a PUT.
KV_DEL = "DEL"
KV_PURGE = "PURGE"


class NatsKvBackend:
    """A single KV bucket on one NATS broker, exposed as a migration Backend."""

    def __init__(self, epoch: int, nc: nats.NATS, bucket: str) -> None:
        self._epoch = epoch
        self._nc = nc
        self._bucket_name = bucket
        self._kv = None  # bound lazily so the object can be built pre-connect
        # NATS delete markers carry an empty value; the envelope (with its
        # logical version) is remembered here so reads/watches can still decode
        # a monotonic version through a deletion.
        self._tombstones: dict[str, RawEntry] = {}

    @property
    def epoch(self) -> int:
        return self._epoch

    @property
    def connection(self) -> nats.NATS:
        return self._nc

    async def bind(self) -> None:
        """Attach to the existing bucket (create it if this is the first run)."""
        js = self._nc.jetstream()
        try:
            self._kv = await js.key_value(self._bucket_name)
        except js_errors.BucketNotFoundError:
            self._kv = await js.create_key_value(bucket=self._bucket_name)

    async def _ensure_bound(self):
        if self._kv is None:
            await self.bind()
        return self._kv

    # --- Backend protocol -------------------------------------------------

    async def get(self, key: str) -> RawEntry | None:
        kv = await self._ensure_bound()
        try:
            entry = await kv.get(key)
        except js_errors.KeyNotFoundError:
            return self._tombstones.get(key)
        except (js_errors.APIError, OSError, nats.errors.TimeoutError) as exc:
            raise BackendUnavailable(str(exc)) from exc
        if entry.operation in (KV_DEL, KV_PURGE):
            cached = self._tombstones.get(key)
            if cached is not None and cached.revision == int(entry.revision):
                return cached
            return RawEntry(key=key, value=b"", revision=int(entry.revision), op="delete", epoch=self._epoch)
        return RawEntry(
            key=entry.key,
            value=entry.value,
            revision=int(entry.revision),
            op="put",
            epoch=self._epoch,
        )

    async def put(self, key: str, value: bytes, *, expected_revision: int) -> RawEntry:
        kv = await self._ensure_bound()
        try:
            if expected_revision == 0:
                revision = await kv.create(key, value)
            else:
                revision = await kv.update(key, value, last=expected_revision)
        except js_errors.KeyWrongLastSequenceError as exc:
            actual = await self._current_revision(key)
            raise RevisionConflict(key, expected_revision, actual) from exc
        except (js_errors.APIError, OSError, nats.errors.TimeoutError) as exc:
            raise BackendUnavailable(str(exc)) from exc
        return RawEntry(key=key, value=value, revision=int(revision), op="put", epoch=self._epoch)

    async def delete(self, key: str, *, expected_revision: int, tombstone: bytes) -> RawEntry:
        kv = await self._ensure_bound()
        try:
            await kv.delete(key, last=expected_revision or None)
        except js_errors.KeyWrongLastSequenceError as exc:
            actual = await self._current_revision(key)
            raise RevisionConflict(key, expected_revision, actual) from exc
        except (js_errors.APIError, OSError, nats.errors.TimeoutError) as exc:
            raise BackendUnavailable(str(exc)) from exc
        # NATS owns the marker's stream sequence; read it back for the cursor.
        marker_revision = await self._marker_revision(key)
        record = RawEntry(
            key=key,
            value=tombstone,
            revision=marker_revision,
            op="delete",
            epoch=self._epoch,
        )
        self._tombstones[key] = record
        return record

    async def _marker_revision(self, key: str) -> int:
        # The KV get path raises on a deleted key; inspect the underlying stream
        # message for the subject to learn the marker's sequence.
        js = self._nc.jetstream()
        subject = f"$KV.{self._bucket_name}.{key}"
        try:
            msg = await js.get_msg(f"KV_{self._bucket_name}", subject=subject)
        except js_errors.NotFoundError:
            return 0
        return int(msg.seq)

    def _from_entry(self, entry) -> RawEntry:
        is_delete = entry.operation in (KV_DEL, KV_PURGE)
        value = entry.value
        if is_delete:
            cached = self._tombstones.get(entry.key)
            if cached is not None and cached.revision == int(entry.revision):
                value = cached.value
        return RawEntry(
            key=entry.key,
            value=value,
            revision=int(entry.revision),
            op="delete" if is_delete else "put",
            epoch=self._epoch,
        )

    async def watch(self, *, resume_from_revision: int = 0) -> AsyncIterator[RawEntry]:
        kv = await self._ensure_bound()
        # Ordered consumer including history, then live updates. A broken
        # connection raises inside iteration; MirrorWatcher restarts watch with
        # the last seen revision, mirroring opt_start_seq resume.
        watcher = await kv.watch(">", include_history=True)
        try:
            async for entry in watcher:
                if entry is None:
                    # Initial-values-done marker; keep iterating for live events.
                    continue
                if entry.revision <= resume_from_revision:
                    continue
                yield self._from_entry(entry)
        finally:
            try:
                await watcher.stop()
            except Exception:  # pragma: no cover - best-effort teardown
                pass

    async def replay(self, *, after_revision: int) -> AsyncIterator[RawEntry]:
        kv = await self._ensure_bound()
        watcher = await kv.watch(">", include_history=True)
        try:
            async for entry in watcher:
                if entry is None:
                    # None marks end-of-data for the initial replay.
                    break
                if entry.revision <= after_revision:
                    continue
                yield self._from_entry(entry)
        finally:
            try:
                await watcher.stop()
            except Exception:  # pragma: no cover - best-effort teardown
                pass

    async def latest_revision(self) -> int:
        kv = await self._ensure_bound()
        try:
            status = await kv.status()
        except (js_errors.APIError, OSError, nats.errors.TimeoutError) as exc:
            raise BackendUnavailable(str(exc)) from exc
        return int(status.stream_info.state.last_seq)

    async def _current_revision(self, key: str) -> int:
        current = await self.get(key)
        return 0 if current is None else current.revision


async def open_backend(
    *,
    epoch: int,
    servers: str | list[str],
    bucket: str,
    **connect_options,
) -> NatsKvBackend:
    """Connect to a broker and bind a KV bucket as a migration backend."""
    nc = await nats.connect(servers, **connect_options)
    backend = NatsKvBackend(epoch=epoch, nc=nc, bucket=bucket)
    await backend.bind()
    return backend
