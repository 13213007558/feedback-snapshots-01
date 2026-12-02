"""Tests for the optional probe commitment frontend.

These tests build two local source directories exposing a backend with the
*same* module name (``demo_backend``) but different capabilities, and exercise
the interleave described in the feature request:

1. a normal probe,
2. a switch to the other build directory, and
3. a build whose metadata was obtained through the build-a-wheel fallback.

The optional machinery lives in :mod:`pyproject_hooks._probe`, which the core
package never imports.
"""

import json
import os
from os.path import join as pjoin

import pytest

from pyproject_hooks import BuildBackendHookCaller
from pyproject_hooks._in_process._in_process import WHEEL_BUILT_MARKER
from pyproject_hooks._probe import (
    ProbeCommitmentError,
    probe_backend,
)

PYPROJECT = (
    '[build-system]\n'
    'build-backend = "demo_backend"\n'
    'backend-path = ["backend"]\n'
)

# Backend A defines its own metadata hook plus the wheel/requirement hooks.
BACKEND_A = '''
import json
import os
from zipfile import ZipFile

LOG = os.environ.get("DEMO_BACKEND_LOG")

def _log(hook):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"backend": os.path.abspath(__file__),
                                "hook": hook}) + "\\n")

def get_requires_for_build_wheel(config_settings):
    _log("get_requires_for_build_wheel")
    return []

def prepare_metadata_for_build_wheel(metadata_directory, config_settings):
    _log("prepare_metadata_for_build_wheel")
    dist = "demo_pkg-1.0.dist-info"
    os.makedirs(os.path.join(metadata_directory, dist), exist_ok=True)
    with open(os.path.join(metadata_directory, dist, "METADATA"), "w") as f:
        f.write("Name: demo-pkg\\nVersion: 1.0\\n")
    return dist

def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    _log("build_wheel")
    name = "demo_pkg-1.0-py3-none-any.whl"
    with ZipFile(os.path.join(wheel_directory, name), "w") as zf:
        zf.writestr("demo_pkg-1.0.dist-info/METADATA",
                    "Name: demo-pkg\\nVersion: 1.0\\n")
    return name
'''

# Backend B only implements build_wheel, so metadata preparation falls back to
# building a wheel and extracting the .dist-info directory from it.
BACKEND_B = '''
import json
import os
from zipfile import ZipFile

LOG = os.environ.get("DEMO_BACKEND_LOG")

def _log(hook):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"backend": os.path.abspath(__file__),
                                "hook": hook}) + "\\n")

def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    _log("build_wheel")
    name = "demo_pkg-1.0-py3-none-any.whl"
    with ZipFile(os.path.join(wheel_directory, name), "w") as zf:
        zf.writestr("demo_pkg/__init__.py", "")
        zf.writestr("demo_pkg-1.0.dist-info/METADATA",
                    "Name: demo-pkg\\nVersion: 1.0\\n")
    return name
'''


@pytest.fixture
def projects(tmp_path):
    proj_a = tmp_path / "projA"
    proj_b = tmp_path / "projB"
    for project, source in ((proj_a, BACKEND_A), (proj_b, BACKEND_B)):
        backend = project / "backend"
        backend.mkdir(parents=True)
        (project / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
        (backend / "demo_backend.py").write_text(source, encoding="utf-8")
    return proj_a, proj_b


@pytest.fixture
def call_log(tmp_path, monkeypatch):
    log = tmp_path / "backend-calls.log"
    monkeypatch.setenv("DEMO_BACKEND_LOG", str(log))
    return log


def _read_calls(log):
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line]


def _hook_caller(project):
    return BuildBackendHookCaller(str(project), "demo_backend", ["backend"])


def test_core_package_does_not_import_probe_machinery():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-c",
         "import sys; import pyproject_hooks;"
         "print(any('pyproject_hooks._probe' in m for m in sys.modules))"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "False"


def test_normal_probe_captures_identity_capabilities_and_fallback(projects):
    proj_a, proj_b = projects
    commit_a = probe_backend(str(proj_a), "demo_backend", ["backend"])

    assert commit_a.backend_repr == "demo_backend"
    assert commit_a.available_hooks == [
        "build_wheel",
        "get_requires_for_build_wheel",
        "prepare_metadata_for_build_wheel",
    ]
    # Backend A implements the metadata hook itself, no fallback expected.
    assert commit_a.expects_fallback("prepare_metadata_for_build_wheel") is None
    commit_a.verify()  # unchanged backend -> commitment still valid

    commit_b = probe_backend(str(proj_b), "demo_backend", ["backend"])
    assert commit_b.available_hooks == ["build_wheel"]
    assert (
        commit_b.expects_fallback("prepare_metadata_for_build_wheel")
        == "build_wheel"
    )
    assert (
        commit_b.expects_fallback("get_requires_for_build_wheel") == "empty_list"
    )


def test_verify_reports_directory_switch_before_running(projects, call_log):
    proj_a, proj_b = projects
    commit_a = probe_backend(str(proj_a), "demo_backend", ["backend"])

    # Point the same relative backend-path at the other build directory.
    commit_a.hook_caller = _hook_caller(proj_b)

    with pytest.raises(ProbeCommitmentError) as excinfo:
        commit_a.verify()

    differences = " ".join(excinfo.value.differences)
    assert "resolved backend-path changed" in differences
    assert "available hooks changed" in differences
    # The mismatch is raised without ever executing a backend hook.
    assert _read_calls(call_log) == []


def test_content_change_is_reported_even_when_capabilities_stay(projects):
    proj_a, _ = projects
    commit = probe_backend(str(proj_a), "demo_backend", ["backend"])
    commit.verify()

    backend_file = proj_a / "backend" / "demo_backend.py"
    backend_file.write_text(
        backend_file.read_text() + "\n# intranet update: same name, new content\n",
        encoding="utf-8",
    )

    with pytest.raises(ProbeCommitmentError) as excinfo:
        commit.verify()
    assert any("backend file content changed" in d for d in excinfo.value.differences)


def test_call_hook_blocks_execution_on_mismatch(projects, call_log):
    proj_a, _ = projects
    commit = probe_backend(str(proj_a), "demo_backend", ["backend"])
    (proj_a / "backend" / "demo_backend.py").write_text(
        BACKEND_B, encoding="utf-8"
    )  # swap in the less-capable backend under the same module name

    wheel_dir = proj_a / "wheels"
    wheel_dir.mkdir()
    with pytest.raises(ProbeCommitmentError):
        commit.call_hook("build_wheel", str(wheel_dir), {})

    # The guarded call must not have started the real hook subprocess.
    assert _read_calls(call_log) == []


def test_prepare_metadata_fallback_artifacts_and_record(projects, call_log, tmp_path):
    _, proj_b = projects
    commit = probe_backend(str(proj_b), "demo_backend", ["backend"])
    caller = _hook_caller(proj_b)

    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    dist_info = caller.prepare_metadata_for_build_wheel(str(metadata_dir), {})

    assert dist_info == "demo_pkg-1.0.dist-info"
    # The fallback built a wheel, dropped a marker, and extracted dist-info.
    assert (metadata_dir / WHEEL_BUILT_MARKER).is_file()
    assert (metadata_dir / "demo_pkg-1.0-py3-none-any.whl").is_file()
    assert (metadata_dir / dist_info / "METADATA").is_file()

    result = commit.record_prepare(str(metadata_dir))
    assert result["used_fallback"] is True
    assert result["fallback_kind"] == "build_wheel"
    assert result["wheel_marker_present"] is True
    assert result["wheels"] == ["demo_pkg-1.0-py3-none-any.whl"]
    assert result["dist_info"] == ["demo_pkg-1.0.dist-info"]

    # The backend hook actually invoked was build_wheel (the fallback path).
    calls = _read_calls(call_log)
    assert [call["hook"] for call in calls] == ["build_wheel"]
    assert calls[0]["backend"].endswith(pjoin("projB", "backend", "demo_backend.py"))

    # While the backend and artefacts stay consistent, verification passes.
    commit.verify()


def test_prepare_fallback_mismatch_is_reported_before_build(
    projects, call_log, tmp_path
):
    _, proj_b = projects
    commit = probe_backend(str(proj_b), "demo_backend", ["backend"])
    caller = _hook_caller(proj_b)

    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    caller.prepare_metadata_for_build_wheel(str(metadata_dir), {})
    commit.record_prepare(str(metadata_dir))

    # Remove the wheel the fallback produced, then change backend content.
    (metadata_dir / "demo_pkg-1.0-py3-none-any.whl").unlink()
    backend_file = proj_b / "backend" / "demo_backend.py"
    backend_file.write_text(
        backend_file.read_text() + "\n# environment updated\n", encoding="utf-8"
    )

    wheel_dir = tmp_path / "wheels"
    wheel_dir.mkdir()
    with pytest.raises(ProbeCommitmentError) as excinfo:
        commit.call_hook("build_wheel", str(wheel_dir), {})

    joined = " ".join(excinfo.value.differences)
    assert "backend file content changed" in joined
    assert "wheels produced by the prepare fallback changed" in joined
    # Only the earlier fallback build ran; the guarded build_wheel was blocked.
    assert [call["hook"] for call in _read_calls(call_log)] == ["build_wheel"]


def test_probe_reports_unimportable_backend(projects):
    proj_a, _ = projects
    (proj_a / "backend" / "demo_backend.py").write_text(
        "raise ImportError('boom')\n", encoding="utf-8"
    )
    from pyproject_hooks import BackendUnavailable

    with pytest.raises(BackendUnavailable):
        probe_backend(str(proj_a), "demo_backend", ["backend"])


def test_object_backend_identity_is_stable_across_processes(tmp_path):
    project = tmp_path / "proj"
    backend = project / "backend"
    backend.mkdir(parents=True)
    (project / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (backend / "demo_backend.py").write_text(
        "class _Api:\n"
        "    def build_wheel(self, wheel_directory, config_settings=None,\n"
        "                     metadata_directory=None):\n"
        "        return 'x.whl'\n"
        "api = _Api()\n",
        encoding="utf-8",
    )

    commitment = probe_backend(str(project), "demo_backend:api", ["backend"])
    assert commitment.backend_repr == "demo_backend:api"
    assert commitment.available_hooks == ["build_wheel"]
    # repr() of the instance would carry a memory address and fail this check.
    commitment.verify()
