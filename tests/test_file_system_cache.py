import hashlib
import os
import pickle
import struct
import subprocess
import sys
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


class TestSharedDirectory:
    """Two writers share a directory; cleanup may only claim owned records."""

    @pytest.fixture
    def shared(self, tmp_path):
        owner = FileSystemCache(tmp_path, threshold=10)
        other = FileSystemCache(tmp_path, threshold=0, hash_method=hashlib.sha512)
        assert owner.set("idle", "owner value", timeout=0)
        assert owner.set("legacy-owned", "approved legacy", mgmt_element=True)
        assert other.set("legacy-other", "other legacy", mgmt_element=True)
        assert other.set("retained", "retained value", timeout=0)
        imported = tmp_path / "import.csv"
        imported.write_bytes(b"sku,count\nA,4\n")
        paths = {
            "idle": owner._get_filename("idle"),
            "legacy-owned": owner._get_filename("legacy-owned"),
            "legacy-other": other._get_filename("legacy-other"),
            "retained": other._get_filename("retained"),
            "import.csv": str(imported),
        }
        before = {label: Path(path).read_bytes() for label, path in paths.items()}
        return owner, other, paths, before

    def test_clear_only_scans_and_removes_owned_records(self, shared):
        owner, _, paths, _ = shared
        candidates = {os.path.basename(path) for path in owner._list_dir()}
        expected = {os.path.basename(paths[k]) for k in ("idle", "legacy-owned")}
        assert candidates == expected
        assert owner.clear()
        removed = {label for label, path in paths.items() if not os.path.exists(path)}
        assert removed == {"idle", "legacy-owned"}

    def test_clear_keeps_import_and_other_writer_bytes(self, shared):
        owner, _, paths, before = shared
        assert owner.clear()
        for label in ("import.csv", "retained", "legacy-other"):
            assert Path(paths[label]).read_bytes() == before[label]

    def test_count_only_includes_owned_data_records(self, shared):
        owner, _, _, _ = shared
        assert owner._file_count == 1
        assert owner.clear()
        assert owner._file_count == 0

    def test_plan_and_report_reconcile(self, shared):
        owner, _, paths, _ = shared
        plan = owner.plan_cleanup("clear")
        assert plan.as_dict()["planned"] == 2
        report = owner.apply_cleanup(plan)
        summary = report.as_dict()
        assert summary["planned"] == len(plan)
        assert summary["deleted"] == 2
        assert summary["accounted"]
        assert summary["count_before"] == 1
        assert summary["count_after"] == 0
        assert not os.path.exists(paths["idle"])
        assert os.path.exists(paths["retained"])

    def test_renewal_between_plan_and_apply_survives(self, shared):
        owner, _, paths, _ = shared
        plan = owner.plan_cleanup("clear")
        assert owner.set("idle", "renewed value", timeout=0)
        report = owner.apply_cleanup(plan)
        assert owner.get("idle") == "renewed value"
        assert [reason for _, reason in report.skipped] == ["renewed since plan"]
        assert not os.path.exists(paths["legacy-owned"])

    @pytest.mark.parametrize("order", [("refresh", "prune"), ("prune", "refresh")])
    def test_sequential_process_orders(self, tmp_path, order):
        initial = FileSystemCache(tmp_path, threshold=0)
        assert initial.set("idle", "expired value", timeout=-10)
        assert initial.set("renewable", "initial value", timeout=600)
        for operation in order:
            subprocess.run(
                [sys.executable, "-B", __file__, operation, str(tmp_path)],
                check=True,
                timeout=10,
            )
        assert initial.get("renewable") == "renewed value"
        assert not os.path.exists(initial._get_filename("idle"))
        assert initial._file_count == 2


class TestCleanupTrail:
    """Local trail across processes: plan, delete and count must reconcile."""

    def test_trail_renew_then_prune(self, tmp_path):
        base = FileSystemCache(tmp_path, threshold=0)
        assert base.set("idle", "expired", timeout=-10)
        assert base.set("renewable", "initial", timeout=600)
        assert base.set("renewable", "renewed", timeout=600)
        plan = base.plan_cleanup("expired")
        report = base.apply_cleanup(plan)
        assert base.get("renewable") == "renewed"
        assert not Path(base._get_filename("idle")).exists()
        assert [entry.path for entry in report.deleted] == [base._get_filename("idle")]
        assert report.as_dict()["accounted"]

    def test_trail_prune_then_renew(self, tmp_path):
        base = FileSystemCache(tmp_path, threshold=0)
        assert base.set("idle", "expired", timeout=-10)
        assert base.set("renewable", "initial", timeout=600)
        base = FileSystemCache(tmp_path, threshold=1)
        assert base.set("new", "new value", timeout=600)
        assert base.get("renewable") == "initial"
        assert not Path(base._get_filename("idle")).exists()
        assert base.set("renewable", "renewed", timeout=600)
        assert base.get("renewable") == "renewed"
        assert base._file_count == 1

    def test_legacy_record_is_readable_but_not_claimed(self, tmp_path):
        cache = FileSystemCache(tmp_path, threshold=0)
        key = "legacy"
        filename = cache._get_filename(key)
        with open(filename, "wb") as f:
            f.write(struct.pack("I", 0))
            pickle.dump("legacy value", f)
        assert cache.get(key) == "legacy value"
        assert cache.has(key)
        assert list(cache._list_dir()) == []
        assert cache.clear()
        assert cache.get(key) == "legacy value"


def _run_process_operation(operation, directory):
    if operation == "refresh":
        cache = FileSystemCache(directory, threshold=0)
        assert cache.set("renewable", "renewed value", timeout=0)
    else:
        assert operation == "prune"
        cache = FileSystemCache(directory, threshold=1)
        assert cache.set("new", "new value", timeout=0)


if __name__ == "__main__":
    _run_process_operation(*sys.argv[1:])
