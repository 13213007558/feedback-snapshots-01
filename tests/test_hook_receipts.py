"""End-to-end coverage for the artifact source receipt of build_wheel.

These tests use minimal local backends to keep the metadata fallback, the
follow-up build and the shared output directory under explicit control.
"""

import hashlib
import json
import os
import zipfile
from os.path import abspath, dirname
from os.path import join as pjoin

import pytest
from testpath import modified_env
from testpath.tempdir import TemporaryDirectory

from pyproject_hooks import BuildBackendHookCaller, BuildReceipt, HookMissing
from tests.compat import tomllib

SAMPLES_DIR = pjoin(dirname(abspath(__file__)), "samples")
BUILDSYS_PKGS = pjoin(SAMPLES_DIR, "buildsys_pkgs")


def get_hooks(pkg):
    source_dir = pjoin(SAMPLES_DIR, pkg)
    with open(pjoin(source_dir, "pyproject.toml"), "rb") as f:
        data = tomllib.load(f)
    return BuildBackendHookCaller(source_dir, data["build-system"]["build-backend"])


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()


def wheel_metadata(path):
    with zipfile.ZipFile(path) as zf:
        names = [n for n in zf.namelist() if n.endswith("dist-info/METADATA")]
        (name,) = names
        return zf.read(name).decode("utf-8")


def hook_calls(log_path):
    if not os.path.isfile(log_path):
        return []
    with open(log_path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


@pytest.fixture
def hook_log():
    with TemporaryDirectory() as td:
        yield pjoin(td, "calls.ndjson")


def test_direct_metadata_build_returns_plain_name(hook_log):
    hooks = get_hooks("pkg_direct")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            dist_info = hooks.prepare_metadata_for_build_wheel(metadatadir, {})
            wheel = hooks.build_wheel(
                builddir, {}, metadata_directory=pjoin(metadatadir, dist_info)
            )

        assert isinstance(wheel, str)
        assert wheel == "receipt_demo-0.1-py3-none-any.whl"
        calls = hook_calls(hook_log)
        assert [c["hook"] for c in calls] == [
            "prepare_metadata_for_build_wheel",
            "build_wheel",
        ]
        # Direct metadata must not be mistaken for a wheel to reuse.
        assert calls[1]["metadata_directory"] is not None


def test_direct_metadata_receipt_says_not_reused(hook_log):
    hooks = get_hooks("pkg_direct")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            dist_info = hooks.prepare_metadata_for_build_wheel(metadatadir, {})
            receipt = hooks.build_wheel(
                builddir,
                {},
                metadata_directory=pjoin(metadatadir, dist_info),
                _return_receipt=True,
            )

        assert isinstance(receipt, BuildReceipt)
        assert receipt.reused is False
        assert receipt.reused_from is None
        assert receipt.source_basename is None
        assert receipt.reuse_skipped is None
        assert receipt.wheel_digest == digest(pjoin(builddir, receipt.wheel))
        assert wheel_metadata(pjoin(builddir, receipt.wheel)).endswith(
            "Marker: direct\n"
        )


def test_fallback_metadata_requires_allow_fallback(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as metadatadir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            with pytest.raises(HookMissing) as exc_info:
                hooks.prepare_metadata_for_build_wheel(
                    metadatadir, {}, _allow_fallback=False
                )
        assert exc_info.value.hook_name == "prepare_metadata_for_build_wheel"
        assert hook_calls(hook_log) == []


def test_fallback_metadata_then_reuse_matches_handoff(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            dist_info = hooks.prepare_metadata_for_build_wheel(
                metadatadir, {"payload": "first"}
            )
            receipt = hooks.build_wheel(
                builddir,
                {"payload": "second"},
                metadata_directory=pjoin(metadatadir, dist_info),
                _return_receipt=True,
            )

        calls = hook_calls(hook_log)
        # The fallback build runs once; the follow-up build must not run.
        assert [c["hook"] for c in calls] == ["build_wheel"]
        assert calls[0]["payload"] == "first"

        assert receipt.reused is True
        assert receipt.reused_from == "build_wheel"
        assert receipt.source_basename == receipt.wheel
        assert receipt.reuse_skipped is None
        assert receipt.wheel_digest == receipt.source_digest
        assert receipt.wheel_digest == digest(pjoin(builddir, receipt.wheel))
        assert wheel_metadata(pjoin(builddir, receipt.wheel)).endswith(
            "Marker: first\n"
        )


def test_reuse_is_rejected_when_same_named_wheel_changed(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            os.makedirs(pjoin(metadatadir, "first-metadata"))
            os.makedirs(pjoin(metadatadir, "other-metadata"))
            dist_info = hooks.prepare_metadata_for_build_wheel(
                pjoin(metadatadir, "first-metadata"), {"payload": "first"}
            )
            first_metadata = pjoin(metadatadir, "first-metadata")
            # An unrelated build replaces the handoff wheel with another
            # file of the same name but different contents.
            other = get_hooks("pkg_wheelonly")
            other.build_wheel(
                pjoin(metadatadir, "other-metadata"), {"payload": "other"}
            )
            os.replace(
                pjoin(
                    metadatadir,
                    "other-metadata",
                    "receipt_demo-0.1-py3-none-any.whl",
                ),
                pjoin(first_metadata, "receipt_demo-0.1-py3-none-any.whl"),
            )

            receipt = hooks.build_wheel(
                builddir,
                {"payload": "rebuilt"},
                metadata_directory=pjoin(first_metadata, dist_info),
                _return_receipt=True,
            )

        calls = hook_calls(hook_log)
        # Fallback build, the unrelated build, then the rebuild after reuse
        # was rejected.
        assert [c["hook"] for c in calls] == ["build_wheel"] * 3
        assert calls[2]["payload"] == "rebuilt"

        assert receipt.reused is False
        assert receipt.source_basename is None
        assert receipt.reuse_skipped == (
            "recorded wheel 'receipt_demo-0.1-py3-none-any.whl' "
            "does not match its handoff digest"
        )
        assert receipt.wheel_digest == digest(pjoin(builddir, receipt.wheel))
        assert wheel_metadata(pjoin(builddir, receipt.wheel)).endswith(
            "Marker: rebuilt\n"
        )


def test_reuse_is_rejected_when_handoff_wheel_removed(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            dist_info = hooks.prepare_metadata_for_build_wheel(
                metadatadir, {"payload": "first"}
            )
            os.remove(pjoin(metadatadir, "receipt_demo-0.1-py3-none-any.whl"))

            receipt = hooks.build_wheel(
                builddir,
                {"payload": "fresh"},
                metadata_directory=pjoin(metadatadir, dist_info),
                _return_receipt=True,
            )

        assert receipt.reused is False
        assert receipt.reuse_skipped == (
            "recorded wheel 'receipt_demo-0.1-py3-none-any.whl' is missing"
        )
        assert wheel_metadata(pjoin(builddir, receipt.wheel)).endswith(
            "Marker: fresh\n"
        )


def test_stale_handoff_does_not_block_rebuilding(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as metadatadir, TemporaryDirectory() as builddir:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            os.makedirs(pjoin(metadatadir, "first-metadata"))
            os.makedirs(pjoin(metadatadir, "other-metadata"))
            dist_info = hooks.prepare_metadata_for_build_wheel(
                pjoin(metadatadir, "first-metadata"), {"payload": "first"}
            )
            first_metadata = pjoin(metadatadir, "first-metadata")
            other = get_hooks("pkg_wheelonly")
            other.build_wheel(
                pjoin(metadatadir, "other-metadata"), {"payload": "other"}
            )
            os.replace(
                pjoin(
                    metadatadir,
                    "other-metadata",
                    "receipt_demo-0.1-py3-none-any.whl",
                ),
                pjoin(first_metadata, "receipt_demo-0.1-py3-none-any.whl"),
            )

            # A caller that does not ask for a receipt still gets the name.
            wheel = hooks.build_wheel(
                builddir,
                {"payload": "rebuilt"},
                metadata_directory=pjoin(first_metadata, dist_info),
            )

            assert isinstance(wheel, str)
            assert wheel == "receipt_demo-0.1-py3-none-any.whl"
            assert wheel_metadata(pjoin(builddir, wheel)).endswith("Marker: rebuilt\n")


def test_shared_output_directory_uses_matching_handoff(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as shared:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            os.makedirs(pjoin(shared, "first-metadata"))
            os.makedirs(pjoin(shared, "second-metadata"))
            first_dist_info = hooks.prepare_metadata_for_build_wheel(
                pjoin(shared, "first-metadata"), {"payload": "first"}
            )
            second_dist_info = hooks.prepare_metadata_for_build_wheel(
                pjoin(shared, "second-metadata"), {"payload": "second"}
            )

            first = hooks.build_wheel(
                shared,
                {"payload": "first-followup"},
                metadata_directory=pjoin(shared, "first-metadata", first_dist_info),
                _return_receipt=True,
            )
            second = hooks.build_wheel(
                shared,
                {"payload": "second-followup"},
                metadata_directory=pjoin(shared, "second-metadata", second_dist_info),
                _return_receipt=True,
            )

        # Both builds wrote the same file name into the shared directory.
        assert first.wheel == second.wheel == "receipt_demo-0.1-py3-none-any.whl"
        assert first.reused and second.reused
        assert first.wheel_digest == first.source_digest
        assert second.wheel_digest == second.source_digest
        assert first.wheel_digest != second.wheel_digest
        assert wheel_metadata(pjoin(shared, second.wheel)).endswith("Marker: second\n")
        # The handoff wheels are kept separate per metadata directory.
        assert first.source_basename == second.source_basename


def test_shared_directory_unrelated_same_named_wheel_is_not_reused(hook_log):
    hooks = get_hooks("pkg_wheelonly")
    with TemporaryDirectory() as shared:
        with modified_env(
            {"PYTHONPATH": BUILDSYS_PKGS, "TEST_HOOKS_CALL_LOG": hook_log}
        ):
            # The metadata fallback and the later build both write
            # ``receipt_demo-0.1-py3-none-any.whl`` into ``shared``.
            dist_info = hooks.prepare_metadata_for_build_wheel(
                shared, {"payload": "audited"}
            )
            recorded = pjoin(shared, "receipt_demo-0.1-py3-none-any.whl")
            recorded_digest = digest(recorded)

            # An unrelated build overwrites that handoff wheel with the
            # same name but different contents.
            other = get_hooks("pkg_wheelonly")
            other.build_wheel(shared, {"payload": "unrelated"})

            receipt = hooks.build_wheel(
                shared,
                {"payload": "replacement"},
                metadata_directory=pjoin(shared, dist_info),
                _return_receipt=True,
            )

        assert receipt.reused is False
        assert receipt.reuse_skipped == (
            "recorded wheel 'receipt_demo-0.1-py3-none-any.whl' "
            "does not match its handoff digest"
        )
        assert receipt.wheel_digest == digest(recorded)
        assert receipt.wheel_digest != recorded_digest
        assert wheel_metadata(recorded).endswith("Marker: replacement\n")
