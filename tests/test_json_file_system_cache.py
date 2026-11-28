"""Acceptance tests for the JSON on-disk migration of the file cache.

The scenarios use a real temporary directory so that the legacy pickle
records, the JSON records and the migrator interact through the file system
exactly as they would during a rollout where old writers stay online for a
while.

Three things must be checkable from the outside:

* the final, currently readable version of a key;
* which decode entry point actually served a read (JSON vs legacy);
* why a staged migration was not committed.
"""

import struct
from time import time
from unittest.mock import patch

from cachelib import FileSystemCache
from cachelib import FileSystemCacheMigrator
from cachelib import JSONFileSystemCache
from cachelib.file import JSON_MARKER


def _backdate_expiry(cache, key, expires):
    """Rewrite a legacy record's 4 byte expiry header in place."""
    filename = cache._get_filename(key)
    with open(filename, "rb") as f:
        raw = f.read()
    with open(filename, "wb") as f:
        f.write(struct.pack("I", int(expires)) + raw[4:])


class TestJsonDiskFormat:
    def test_json_records_carry_envelope_and_are_restricted_readable(self, tmpdir):
        writer = JSONFileSystemCache(tmpdir, threshold=0)
        writer.set("alpha", {"x": 1}, timeout=100)
        filename = writer._get_filename("alpha")
        with open(filename, "rb") as f:
            raw = f.read()
        assert raw[:1] == b"{"
        assert JSON_MARKER.encode() in raw

        restricted = JSONFileSystemCache(tmpdir, threshold=0, restricted=True)
        with (
            patch.object(
                JSONFileSystemCache,
                "_decode_json_record",
                wraps=restricted._decode_json_record,
            ) as json_decode,
            patch.object(JSONFileSystemCache, "_decode_legacy_record") as legacy_decode,
        ):
            assert restricted.get("alpha") == {"x": 1}
            assert json_decode.called
            assert not legacy_decode.called

    def test_legacy_record_uses_legacy_decode_entry_until_migrated(self, tmpdir):
        legacy = FileSystemCache(tmpdir, threshold=0)
        legacy.set("old", "pickle-value", timeout=100)

        reader = JSONFileSystemCache(tmpdir, threshold=0)
        with (
            patch.object(
                JSONFileSystemCache,
                "_decode_legacy_record",
                wraps=reader._decode_legacy_record,
            ) as legacy_decode,
            patch.object(JSONFileSystemCache, "_decode_json_record") as json_decode,
        ):
            assert reader.get("old") == "pickle-value"
            assert legacy_decode.called
            assert not json_decode.called

        restricted = JSONFileSystemCache(tmpdir, threshold=0, restricted=True)
        with patch.object(
            JSONFileSystemCache, "_decode_legacy_record"
        ) as legacy_decode:
            # restricted process must never run the pickle decoder
            assert restricted.get("old") is None
            assert not legacy_decode.called


class TestMigrationAcceptance:
    def test_interleaved_migration_update_and_expiry(self, tmpdir):
        legacy = FileSystemCache(tmpdir, threshold=0)
        json_writer = JSONFileSystemCache(tmpdir, threshold=0)
        migrator = FileSystemCacheMigrator(str(tmpdir))

        # 1. old writers leave two legacy records and one just-expired record
        legacy.set("migrate-me", "old-value", timeout=100)
        legacy.set("race", "v1", timeout=100)
        legacy.set("gone", "stale", timeout=1)
        _backdate_expiry(legacy, "gone", int(time()) - 1)

        # 2. stage both live legacy records
        pending_migrate = migrator.prepare("migrate-me")
        pending_race = migrator.prepare("race")
        assert pending_migrate is not None
        assert pending_race is not None

        # 3. interleave: a normal update rewrites one staged key as JSON
        assert json_writer.set("race", "v2-normal-update", timeout=100)

        # 4a. the untouched key commits and keeps its original expiry
        committed = migrator.commit(pending_migrate)
        assert committed.migrated is True
        assert committed.reason == FileSystemCacheMigrator.REASON_MIGRATED
        assert committed.expires == pending_migrate.expires

        # 4b. the updated key cannot be committed from the stale snapshot
        rejected = migrator.commit(pending_race)
        assert rejected.migrated is False
        assert rejected.reason == FileSystemCacheMigrator.REASON_ALREADY_JSON

        # 5. a just-expired record is refused with an explicit reason
        expired = migrator.migrate("gone")
        assert expired.migrated is False
        assert expired.reason == FileSystemCacheMigrator.REASON_EXPIRED

        # 6. final readable versions, seen by the restricted process
        restricted = JSONFileSystemCache(tmpdir, threshold=0, restricted=True)
        with (
            patch.object(
                JSONFileSystemCache,
                "_decode_json_record",
                wraps=restricted._decode_json_record,
            ) as json_decode,
            patch.object(JSONFileSystemCache, "_decode_legacy_record") as legacy_decode,
        ):
            assert restricted.get("migrate-me") == "old-value"
            assert restricted.get("race") == "v2-normal-update"
            assert restricted.get("gone") is None
            assert json_decode.call_count == 2
            assert not legacy_decode.called

        # 7. migrated JSON record preserves the original absolute expiry
        with open(legacy._get_filename("migrate-me"), "rb") as f:
            migrated_raw = f.read()
        migrated_expires, _ = JSONFileSystemCache(
            tmpdir, threshold=0
        )._decode_json_record(migrated_raw)
        assert migrated_expires == pending_migrate.expires

    def test_legacy_rewrite_after_prepare_is_reported_as_conflict(self, tmpdir):
        legacy = FileSystemCache(tmpdir, threshold=0)
        legacy.set("race", "v1", timeout=100)
        migrator = FileSystemCacheMigrator(str(tmpdir))

        pending = migrator.prepare("race")
        # an old writer rewrites the same key, still in the legacy format
        legacy.set("race", "v1-rewritten", timeout=100)

        result = migrator.commit(pending)
        assert result.migrated is False
        assert result.reason == FileSystemCacheMigrator.REASON_CONFLICT
        assert FileSystemCache(tmpdir, threshold=0).get("race") == "v1-rewritten"

    def test_migration_is_idempotent_and_reports_missing(self, tmpdir):
        legacy = FileSystemCache(tmpdir, threshold=0)
        legacy.set("once", "value", timeout=100)
        migrator = FileSystemCacheMigrator(str(tmpdir))

        first = migrator.migrate("once")
        assert first.migrated is True
        assert first.reason == FileSystemCacheMigrator.REASON_MIGRATED

        second = migrator.migrate("once")
        assert second.migrated is False
        assert second.reason == FileSystemCacheMigrator.REASON_ALREADY_JSON

        missing = migrator.migrate("never-written")
        assert missing.migrated is False
        assert missing.reason == FileSystemCacheMigrator.REASON_MISSING

    def test_prepare_all_migrates_only_live_legacy_records(self, tmpdir):
        legacy = FileSystemCache(tmpdir, threshold=0)
        json_writer = JSONFileSystemCache(tmpdir, threshold=0)
        legacy.set("a", 1, timeout=100)
        legacy.set("b", 2, timeout=100)
        json_writer.set("c", 3, timeout=100)

        migrator = FileSystemCacheMigrator(str(tmpdir))
        results = migrator.migrate_all()
        migrated_keys = {r.key for r in results if r.migrated}
        assert migrated_keys == {
            migrator._key_from_filename(legacy._get_filename("a")),
            migrator._key_from_filename(legacy._get_filename("b")),
        }
        restricted = JSONFileSystemCache(tmpdir, threshold=0, restricted=True)
        assert restricted.get("a") == 1
        assert restricted.get("b") == 2
        assert restricted.get("c") == 3
