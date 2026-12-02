import hashlib
import os
import struct
import threading
from pathlib import Path
from time import sleep
from unittest.mock import Mock
from unittest.mock import patch

import pytest
from clear import ClearTests
from common import CommonTests
from has import HasTests
from serializer import SerializerTests

from cachelib import FileSystemCache
from cachelib.file import CacheVersion
from cachelib.serializers import BaseSerializer


class SillySerializer(BaseSerializer):
    """A pointless serializer only for testing"""

    def dump(self, value, fs):
        fs.write(f"{repr(value)}{os.linesep}".encode())

    def load(self, fs):
        try:
            loaded = eval(fs.readline().decode())
        # When all file content has been read eval will
        # turn the EOFError into SyntaxError which is not
        # handled by cachelib
        except SyntaxError as e:
            raise EOFError from e
        return loaded


class CustomSerializerCache(FileSystemCache):
    """Our custom cache client with non-default serializer"""

    # overwrite serializer
    serializer = SillySerializer()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)


class CustomHashingMethodCache(FileSystemCache):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, hash_method=hashlib.sha256, **kwargs)


@pytest.fixture(
    autouse=True,
    params=[
        FileSystemCache,
        CustomSerializerCache,
        CustomHashingMethodCache,
    ],
)
def cache_factory(request, tmpdir):
    def _factory(self, *args, **kwargs):
        client = request.param(tmpdir, *args, **kwargs)
        return client

    request.cls.cache_factory = _factory


class TestFileSystemCache(CommonTests, ClearTests, HasTests, SerializerTests):
    # override parent sample since these must implement buffer interface
    sample_pairs = {
        "bacon": "eggs",
        "sausage": "spam",
        "brandy": "lobster",
        "truffle": "wine",
        "sauce": "truffle pate",
        "cravettes": "mournay sauce",
    }

    def test_EOFError(self, caplog):
        cache = self.cache_factory(threshold=1)
        assert cache.set_many(self.sample_pairs)
        file_names = [cache._get_filename(k) for k in self.sample_pairs.keys()]
        # truncate files to erase content
        for fpath in file_names:
            open(fpath, "w").close()
        assert cache.set("test", "EOFError")
        assert "Exception raised" in caplog.text

    def test_threshold(self):
        threshold = len(self.sample_pairs) // 2
        cache = self.cache_factory(threshold=threshold)
        assert cache.set_many(self.sample_pairs)
        assert cache._file_count == 4
        # due to autouse=True a single tmpdir is used
        # for each test so we need to clear it
        assert cache.clear()
        cache = self.cache_factory(threshold=0)
        assert cache.set_many(self.sample_pairs)
        assert not cache._file_count

    def test_file_counting(self):
        cache = self.cache_factory()
        assert cache.set_many(self.sample_pairs)
        assert cache._file_count == len(self.sample_pairs)
        assert cache.clear()
        assert cache._file_count == 0

    def test_file_counting_on_override(self):
        cache = self.cache_factory()
        assert cache.set_many(self.sample_pairs)
        assert cache._file_count == len(self.sample_pairs)
        assert cache.set_many(self.sample_pairs)
        # count should remain the same
        assert cache._file_count == len(self.sample_pairs)

    def test_prune_old_entries(self):
        threshold = 2 * len(self.sample_pairs) - 1
        cache = self.cache_factory(threshold=threshold)
        for k, v in self.sample_pairs.items():
            assert cache.set(f"{k}-t1", v, timeout=1)
            assert cache.set(f"{k}-t10", v, timeout=10)
        sleep(3)
        for k, v in self.sample_pairs.items():
            assert cache.set(k, v)
            assert cache.has(f"{k}-t10")
            assert not cache.has(f"{k}-t1")

    def test_run_safely_succeeds_on_first_try(self):
        """_run_safely returns the function's result when no error is raised."""
        cache = self.cache_factory()
        result = cache._run_safely(lambda: 42)
        assert result == 42

    def test_run_safely_retries_on_permission_error(self):
        """
        _run_safely retries when PermissionError is raised
        (e.g. Windows NTFS race).
        """
        cache = self.cache_factory()
        flaky = Mock(
            side_effect=[PermissionError("locked"), PermissionError("locked"), "ok"]
        )

        with patch("cachelib.file.sleep") as mock_sleep:
            result = cache._run_safely(flaky)

        assert result == "ok"
        assert flaky.call_count == 3
        assert mock_sleep.call_count == 2

    def test_run_safely_exhausts_retries_and_returns_none(self):
        """
        _run_safely returns None when PermissionError persists
        beyond max_sleep_time.
        """
        cache = self.cache_factory()

        def always_fails():
            raise PermissionError("locked")

        with patch("cachelib.file.sleep"):
            result = cache._run_safely(always_fails)

        assert result is None

    def test_run_safely_does_not_retry_other_errors(self):
        """_run_safely does not catch non-PermissionError exceptions."""
        cache = self.cache_factory()

        def raises_file_not_found():
            raise FileNotFoundError("missing")

        with pytest.raises(FileNotFoundError):
            cache._run_safely(raises_file_not_found)

    def test_run_safely_exponential_backoff(self):
        """_run_safely doubles the wait_step on each retry."""
        cache = self.cache_factory()
        flaky = Mock(
            side_effect=[
                PermissionError("locked"),
                PermissionError("locked"),
                PermissionError("locked"),
                "ok",
            ]
        )

        with patch("cachelib.file.sleep") as mock_sleep:
            cache._run_safely(flaky)

        sleep_calls = [c.args[0] for c in mock_sleep.call_args_list]
        # Each wait should double the previous
        assert sleep_calls[1] == sleep_calls[0] * 2
        assert sleep_calls[2] == sleep_calls[1] * 2

    def test_mgmt_element_set_not_counted(self, tmpdir):
        """set with mgmt_element=True should not affect _file_count."""
        cache = FileSystemCache(tmpdir)
        before = cache._file_count
        cache.set("__internal_key", 42, mgmt_element=True)
        assert cache._file_count == before

    def test_mgmt_element_delete_not_counted(self, tmpdir):
        """delete with mgmt_element=True should not affect _file_count."""
        cache = FileSystemCache(tmpdir)
        cache.set("__internal_key", 42, mgmt_element=True)
        before = cache._file_count
        cache.delete("__internal_key", mgmt_element=True)
        assert cache._file_count == before

    def test_has_on_expired_key_returns_false(self, tmpdir):
        from time import sleep

        cache = FileSystemCache(tmpdir)
        cache.set("expiring", "value", timeout=1)
        sleep(2)
        assert cache.has("expiring") is False


class TestVersionedUpdates:
    """Regression coverage for optional versioned read-modify-write updates."""

    @staticmethod
    def _header(path):
        with open(path, "rb") as f:
            return struct.unpack("I", f.read(4))[0]

    def test_update_only_while_version_is_current(self, tmp_path):
        now = [10_000.0]
        writer = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        reader = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        path = Path(writer._get_filename("counter"))

        assert writer.set("counter", 5, timeout=10)
        value, version = reader.get_versioned("counter")
        assert (value, version.generation) == (5, path.stat().st_ino)
        assert version.expires_at == 10_010
        before_files = {entry.name for entry in tmp_path.iterdir()}

        assert reader.update_versioned("counter", version, value + 1, timeout=10)
        assert writer.get("counter") == 6
        after_update = reader.get_versioned("counter")[1]

        # The first reader now holds a stale version: the value may only be
        # added back once for the read that is still current.
        assert not reader.update_versioned("counter", version, 7, timeout=10)
        assert writer.get("counter") == 6
        assert reader.get_versioned("counter")[1] == after_update
        assert self._header(path) == 10_010
        assert {entry.name for entry in tmp_path.iterdir()} == before_files

    def test_expired_generation_cannot_be_revived_after_same_value_rebuild(
        self, tmp_path
    ):
        now = [10_000.0]
        writer = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        reader = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        path = Path(writer._get_filename("counter"))

        assert writer.set("counter", 5, timeout=10)
        value, version = reader.get_versioned("counter")
        assert (value, version.expires_at) == (5, 10_010)

        now[0] = 10_010.5
        assert reader.get_versioned("counter") == (None, None)
        assert reader.has("counter") is False

        # A new count created after expiration is a new generation even when
        # it starts from the same numeric value.
        now[0] = 10_011.0
        assert writer.set("counter", 5, timeout=10)
        rebuilt_value, rebuilt = reader.get_versioned("counter")
        assert (rebuilt_value, rebuilt.expires_at) == (5, 10_021)
        assert rebuilt.generation != version.generation

        assert not reader.update_versioned("counter", version, 6, timeout=10)
        assert writer.get("counter") == 5
        assert reader.get_versioned("counter")[1] == rebuilt
        assert self._header(path) == 10_021

        # A version read from the rebuilt generation is still usable.
        assert reader.update_versioned("counter", rebuilt, 6, timeout=10)
        assert writer.get("counter") == 6
        assert self._header(path) == 10_021

    def test_stored_none_can_be_updated_with_its_version(self, tmp_path):
        cache = FileSystemCache(tmp_path, threshold=0)
        assert cache.set("empty", None, timeout=0)
        value, version = cache.get_versioned("empty")
        assert value is None
        assert version is not None
        assert cache.update_versioned("empty", version, "filled")
        assert cache.get("empty") == "filled"

    def test_default_clock_honors_patched_time(self, tmp_path):
        now = [10_000.0]
        cache = FileSystemCache(tmp_path, threshold=0)
        with patch("cachelib.file.time", side_effect=lambda: now[0]):
            assert cache.set("leased", "value", timeout=1)
            assert cache.get("leased") == "value"
            now[0] = 10_001.5
            assert cache.get("leased") is None
            assert cache.has("leased") is False

    def test_refused_update_keeps_value_and_expiration(self, tmp_path):
        now = [10_000.0]
        writer = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        reader = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        path = Path(writer._get_filename("counter"))

        assert writer.set("counter", 1, timeout=25)
        old_version = reader.get_versioned("counter")[1]
        assert writer.set("counter", 2, timeout=5)
        assert self._header(path) == 10_005

        assert not reader.update_versioned("counter", old_version, 3, timeout=25)
        assert reader.get("counter") == 2
        assert self._header(path) == 10_005

        # An expired entry also refuses an update, even though its bytes
        # still exist and reading yields None.
        now[0] = 10_006.0
        current = reader.get_versioned("counter")
        assert current == (None, None)
        assert not reader.update_versioned(
            "counter", CacheVersion(0, 0, 0, 0), 3, timeout=25
        )
        assert reader.has("counter") is False

    def test_update_without_timeout_preserves_original_expiration(self, tmp_path):
        now = [10_000.0]
        cache = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        path = Path(cache._get_filename("counter"))
        assert cache.set("counter", 4, timeout=10)
        value, version = cache.get_versioned("counter")

        assert cache.update_versioned("counter", version, value + 1)
        assert cache.get("counter") == 5
        assert self._header(path) == 10_010

        now[0] = 10_010.5
        assert cache.get("counter") is None

    def test_replace_failure_leaves_old_entry_and_no_new_value(self, tmp_path):
        now = [10_000.0]
        writer = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        failed = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        path = Path(writer._get_filename("counter"))

        assert writer.set("counter", 2, timeout=10)
        value, version = failed.get_versioned("counter")

        def failing_replace(*args, **kwargs):
            raise OSError("simulated replace failure")

        real_run_safely = failed._run_safely

        def fail_only_replace(fn, *args, **kwargs):
            if fn is os.replace:
                return failing_replace(fn, *args, **kwargs)
            return real_run_safely(fn, *args, **kwargs)

        with patch.object(failed, "_run_safely", side_effect=fail_only_replace):
            assert not failed.update_versioned("counter", version, 3, timeout=10)

        assert writer.get("counter") == 2
        assert self._header(path) == 10_010
        cache_files = {entry.name for entry in tmp_path.iterdir()}
        # threshold=0 stores no management count file; only the entry remains
        # and no temporary transaction file survives.
        assert cache_files == {path.name}
        assert writer.get_versioned("counter")[1] == version

    def test_custom_serializer_is_supported(self, tmp_path):
        cache = FileSystemCache(tmp_path, threshold=0)
        cache.serializer = SillySerializer()
        assert cache.set("answer", 41, timeout=0)
        value, version = cache.get_versioned("answer")
        assert value == 41
        assert cache.update_versioned("answer", version, 42)
        assert cache.get("answer") == 42
        assert not cache.update_versioned("answer", version, 43)
        assert cache.get("answer") == 42

    def test_update_uses_the_serializer_of_the_writing_instance(self, tmp_path):
        class TextSerializer(BaseSerializer):
            def dump(self, value, fs):
                fs.write(value.encode())

            def load(self, fs):
                return fs.read().decode()

        now = [10_000.0]
        reader = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        reader.serializer = TextSerializer()
        writer = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        writer.serializer = TextSerializer()

        assert writer.set("note", "hello", timeout=0)
        value, version = reader.get_versioned("note")
        assert value == "hello"
        assert reader.update_versioned("note", version, "hello world")
        assert writer.get("note") == "hello world"

    def test_two_instances_commit_one_increment(self, tmp_path):
        now = [10_000.0]
        first = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        second = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        assert first.set("counter", 10, timeout=0)

        value, version = first.get_versioned("counter")
        assert second.update_versioned("counter", version, value + 1)
        assert first.get("counter") == 11
        # Both instances read the same pre-update version exactly once.
        assert not first.update_versioned("counter", version, value + 1)

    def test_threads_submitting_same_version_commit_once(self, tmp_path):
        now = [10_000.0]
        cache = FileSystemCache(tmp_path, threshold=0, time_func=lambda: now[0])
        assert cache.set("counter", 0, timeout=0)
        _value, version = cache.get_versioned("counter")
        results = []
        barrier = threading.Barrier(8)

        def update():
            barrier.wait()
            results.append(cache.update_versioned("counter", version, 1))

        threads = [threading.Thread(target=update) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert results.count(True) == 1
        assert cache.get("counter") == 1
