"""Test backend returning artifacts from configurable locations.

Don't use this for any real code.
"""

import os
import tarfile
from os.path import join as pjoin
from zipfile import ZipFile

WHEEL_NAME = "pkg_outputs-0.5-py2.py3-none-any.whl"
SDIST_NAME = "pkg_outputs-0.5.tar.gz"
DIST_INFO = "pkg_outputs-0.5.dist-info"


def _write_metadata(parent):
    dist_info = pjoin(parent, DIST_INFO)
    os.makedirs(dist_info, exist_ok=True)
    with open(pjoin(dist_info, "METADATA"), "w", encoding="utf-8") as f:
        f.write("Metadata-Version: 2.1\nName: pkg-outputs\nVersion: 0.5\n")
    return DIST_INFO


def _write_wheel(path):
    with ZipFile(path, "w") as zf:
        zf.writestr("pkg_outputs.py", "VALUE = 1\n")
        zf.writestr(
            DIST_INFO + "/METADATA",
            "Metadata-Version: 2.1\nName: pkg-outputs\nVersion: 0.5\n",
        )
    return path


def _write_sdist(path):
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        tf.add("pyproject.toml", arcname="pkg_outputs-0.5/pyproject.toml")
    return path


def _mode(config_settings):
    return config_settings.get("return_mode", "normal")


def _elsewhere(config_settings):
    return config_settings["elsewhere_directory"]


def _place_wheel(directory, config_settings):
    """Create a wheel and return the name/path the backend reports."""
    mode = _mode(config_settings)
    _write_wheel(pjoin(directory, WHEEL_NAME))

    if mode == "normal":
        return WHEEL_NAME
    if mode == "alias":
        os.symlink(WHEEL_NAME, pjoin(directory, "wheel-alias.whl"))
        return "wheel-alias.whl"
    if mode in {"elsewhere", "traversal", "symlink_out"}:
        other = _elsewhere(config_settings)
        os.makedirs(other, exist_ok=True)
        other_target = _write_wheel(pjoin(other, WHEEL_NAME))
        if mode == "elsewhere":
            return other_target
        if mode == "traversal":
            return os.path.relpath(other_target, directory)
        os.symlink(other_target, pjoin(directory, "outside-link.whl"))
        return "outside-link.whl"
    if mode == "wrong_type":
        return _write_sdist(pjoin(directory, SDIST_NAME))
    if mode == "metadata_dir":
        return _write_metadata(directory)
    raise ValueError(mode)


def prepare_metadata_for_build_wheel(metadata_directory, config_settings):
    mode = _mode(config_settings)
    _write_metadata(metadata_directory)

    if mode == "normal":
        return DIST_INFO
    if mode == "alias":
        os.symlink(DIST_INFO, pjoin(metadata_directory, "metadata-alias"))
        return "metadata-alias"
    if mode in {"elsewhere", "traversal"}:
        other = _elsewhere(config_settings)
        os.makedirs(other, exist_ok=True)
        _write_metadata(other)
        if mode == "elsewhere":
            return pjoin(other, DIST_INFO)
        return os.path.relpath(pjoin(other, DIST_INFO), metadata_directory)
    if mode == "symlink_out":
        other = _elsewhere(config_settings)
        os.makedirs(other, exist_ok=True)
        _write_metadata(other)
        os.symlink(
            pjoin(other, DIST_INFO), pjoin(metadata_directory, "outside-metadata")
        )
        return "outside-metadata"
    if mode == "wrong_type":
        return _write_wheel(pjoin(metadata_directory, WHEEL_NAME))
    raise ValueError(mode)


def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    return _place_wheel(wheel_directory, config_settings)


def build_sdist(sdist_directory, config_settings):
    mode = _mode(config_settings)
    _write_sdist(pjoin(sdist_directory, SDIST_NAME))

    if mode == "normal":
        return SDIST_NAME
    if mode == "alias":
        os.symlink(SDIST_NAME, pjoin(sdist_directory, "sdist-alias.tar.gz"))
        return "sdist-alias.tar.gz"
    if mode in {"elsewhere", "traversal", "symlink_out"}:
        other = _elsewhere(config_settings)
        os.makedirs(other, exist_ok=True)
        other_target = _write_sdist(pjoin(other, SDIST_NAME))
        if mode == "elsewhere":
            return other_target
        if mode == "traversal":
            return os.path.relpath(other_target, sdist_directory)
        os.symlink(other_target, pjoin(sdist_directory, "outside-link.tar.gz"))
        return "outside-link.tar.gz"
    if mode == "wrong_type":
        return _write_wheel(pjoin(sdist_directory, WHEEL_NAME))
    raise ValueError(mode)
