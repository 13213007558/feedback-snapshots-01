import os
from os.path import abspath, dirname
from os.path import join as pjoin
import tarfile
import zipfile

import pytest
from testpath import modified_env
from testpath.tempdir import TemporaryDirectory

from pyproject_hooks import BuildBackendHookCaller, InvalidHookOutput
from tests.compat import tomllib

SAMPLES_DIR = pjoin(dirname(abspath(__file__)), "samples")
BUILDSYS_PKGS = pjoin(SAMPLES_DIR, "buildsys_pkgs")
SOURCE_DIR = pjoin(SAMPLES_DIR, "pkg_outputs")


def get_hooks(validate_output=True):
    with open(pjoin(SOURCE_DIR, "pyproject.toml"), "rb") as f:
        data = tomllib.load(f)
    return BuildBackendHookCaller(
        SOURCE_DIR,
        data["build-system"]["build-backend"],
        validate_output=validate_output,
    )


def run_hook(hook, outdir, elsewhere, mode, validate_output=True):
    hooks = get_hooks(validate_output=validate_output)
    settings = {"return_mode": mode, "elsewhere_directory": elsewhere}
    with modified_env({"PYTHONPATH": BUILDSYS_PKGS}):
        return getattr(hooks, hook)(outdir, settings)


# (hook, stage type, accepted suffix, content member a publisher would read)
ARTIFACTS = [
    ("prepare_metadata_for_build_wheel", "metadata", None, "METADATA"),
    ("build_wheel", "wheel", ".whl", "pkg_outputs.py"),
    ("build_sdist", "sdist", ".tar.gz", "pyproject.toml"),
]

# Modes which are still inside the permitted output tree, and must be accepted.
ACCEPTED_MODES = ("normal", "alias")
# Modes which must not be handed to a publisher.
REJECTED_MODES = ("elsewhere", "traversal", "symlink_out", "wrong_type")


def read_published(path, stage):
    """Open an artifact the way a publishing step would."""
    if stage == "metadata":
        return os.path.isfile(pjoin(path, "METADATA"))
    if stage == "wheel":
        with zipfile.ZipFile(path) as zf:
            return "pkg_outputs.py" in zf.namelist()
    with tarfile.open(path) as tf:
        return any(name.endswith("pyproject.toml") for name in tf.getnames())


def test_accepted_outputs_are_the_files_the_publisher_opens():
    for hook, stage, _, _ in ARTIFACTS:
        for mode in ACCEPTED_MODES:
            with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
                result = run_hook(hook, outdir, other, mode)
                assert isinstance(result, str)

                # A publisher resolves the returned name against the directory
                # this call was given; the alias still lives inside that tree.
                opened = abspath(pjoin(outdir, result))
                assert os.path.commonpath([abspath(outdir), opened]) == abspath(
                    outdir
                )
                assert os.path.exists(opened)
                assert read_published(opened, stage)


def test_rejected_outputs_never_reach_the_publisher():
    for hook, _, _, _ in ARTIFACTS:
        for mode in REJECTED_MODES:
            with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
                published = []

                def publish(value):
                    published.append(abspath(pjoin(outdir, value)))

                with pytest.raises(InvalidHookOutput) as exc:
                    publish(run_hook(hook, outdir, other, mode))

                # The rejected value was never returned, so nothing was sent
                # to publishing, and it cannot feed a later stage either.
                assert published == []
                assert exc.value.hook_name == hook
                assert exc.value.directory == abspath(outdir)


def test_location_outside_the_stage_directory_is_rejected():
    for hook, _, _, _ in ARTIFACTS:
        for mode in ("elsewhere", "traversal", "symlink_out"):
            with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
                with pytest.raises(InvalidHookOutput):
                    run_hook(hook, outdir, other, mode)

                # The same value without validation shows where it pointed.
                with TemporaryDirectory() as checkdir:
                    raw = run_hook(
                        hook, checkdir, other, mode, validate_output=False
                    )
                    real_checkdir = os.path.realpath(checkdir)
                    resolved = os.path.realpath(pjoin(checkdir, raw))
                    common = os.path.commonpath([real_checkdir, resolved])
                    assert common != real_checkdir


def test_type_must_match_the_approved_stage():
    with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
        # A metadata hook must return a directory, not a wheel name.
        with pytest.raises(InvalidHookOutput):
            run_hook("prepare_metadata_for_build_wheel", outdir, other, "wrong_type")

    with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
        # A wheel hook must return a wheel, not a metadata directory.
        with pytest.raises(InvalidHookOutput):
            run_hook("build_wheel", outdir, other, "metadata_dir")

    with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
        # An sdist hook must return an sdist, not a wheel written next to it.
        with pytest.raises(InvalidHookOutput):
            run_hook("build_sdist", outdir, other, "wrong_type")


def test_unchecked_calls_keep_the_original_return_type():
    for hook, _, _, _ in ARTIFACTS:
        for mode in ("normal", "alias", "elsewhere", "traversal", "wrong_type"):
            with TemporaryDirectory() as outdir, TemporaryDirectory() as other:
                result = run_hook(
                    hook, outdir, other, mode, validate_output=False
                )
                assert isinstance(result, str)
                if mode == "normal":
                    assert result in {
                        "pkg_outputs-0.5.dist-info",
                        "pkg_outputs-0.5-py2.py3-none-any.whl",
                        "pkg_outputs-0.5.tar.gz",
                    }
                elif mode == "elsewhere":
                    assert os.path.isabs(result)
                    assert os.path.dirname(result) == other
