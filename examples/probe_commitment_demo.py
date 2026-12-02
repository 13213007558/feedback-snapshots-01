"""Runnable demonstration of the optional probe commitment.

It constructs, under a temporary working area, two local build directories that
expose a backend with the same module name but different capabilities:

* ``projA`` implements ``prepare_metadata_for_build_wheel`` itself;
* ``projB`` omits it, so metadata is obtained by building a wheel (the PEP 517
  fallback).

It then interleaves a normal probe, a directory switch, and a build with
already-prepared metadata, printing the backend/hook actually called, the
artefacts produced, and - when the in-tree backend content changes - the
mismatch reported *before* any hook is allowed to run.

Run with the project interpreter::

    python examples/probe_commitment_demo.py
"""

import json
import os
import shutil
import tempfile

from pyproject_hooks import BuildBackendHookCaller
from pyproject_hooks._probe import ProbeCommitmentError, probe_backend

PYPROJECT = (
    '[build-system]\n'
    'build-backend = "demo_backend"\n'
    'backend-path = ["backend"]\n'
)

BACKEND_A = '''
import json, os
from zipfile import ZipFile
LOG = os.environ.get("DEMO_BACKEND_LOG")
def _log(hook):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            entry = json.dumps(
                {"backend": os.path.abspath(__file__), "hook": hook})
            f.write(entry + "\\n")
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
        zf.writestr(
            "demo_pkg-1.0.dist-info/METADATA",
            "Name: demo-pkg\\nVersion: 1.0\\n",
        )
    return name
'''

BACKEND_B = '''
import json, os
from zipfile import ZipFile
LOG = os.environ.get("DEMO_BACKEND_LOG")
def _log(hook):
    if LOG:
        with open(LOG, "a", encoding="utf-8") as f:
            entry = json.dumps(
                {"backend": os.path.abspath(__file__), "hook": hook})
            f.write(entry + "\\n")
def build_wheel(wheel_directory, config_settings, metadata_directory=None):
    _log("build_wheel")
    name = "demo_pkg-1.0-py3-none-any.whl"
    with ZipFile(os.path.join(wheel_directory, name), "w") as zf:
        zf.writestr("demo_pkg/__init__.py", "")
        zf.writestr(
            "demo_pkg-1.0.dist-info/METADATA",
            "Name: demo-pkg\\nVersion: 1.0\\n",
        )
    return name
'''


def make_project(root, name, source):
    project = os.path.join(root, name)
    backend = os.path.join(project, "backend")
    os.makedirs(backend)
    with open(os.path.join(project, "pyproject.toml"), "w", encoding="utf-8") as f:
        f.write(PYPROJECT)
    with open(os.path.join(backend, "demo_backend.py"), "w", encoding="utf-8") as f:
        f.write(source)
    return project


def main():
    workdir = tempfile.mkdtemp(prefix="probe-commitment-demo-")
    log_path = os.path.join(workdir, "backend-calls.log")
    os.environ["DEMO_BACKEND_LOG"] = log_path
    try:
        proj_a = make_project(workdir, "projA", BACKEND_A)
        proj_b = make_project(workdir, "projB", BACKEND_B)

        print("### 1. Normal probe (projA: full-capability backend)")
        commit_a = probe_backend(proj_a, "demo_backend", ["backend"])
        print("backend:", commit_a.backend_repr)
        print("available hooks:", commit_a.available_hooks)
        print("metadata fallback:",
              commit_a.expects_fallback("prepare_metadata_for_build_wheel"))
        commit_a.verify()
        print("re-verify unchanged: OK")

        print("\n### 2. Switch directory (projB: same name, fewer capabilities)")
        commit_b = probe_backend(proj_b, "demo_backend", ["backend"])
        print("available hooks:", commit_b.available_hooks)
        print("metadata fallback:",
              commit_b.expects_fallback("prepare_metadata_for_build_wheel"))

        print("\n### 3. Prepare metadata via the build-wheel fallback")
        metadata_dir = os.path.join(workdir, "metadata")
        os.makedirs(metadata_dir)
        caller = BuildBackendHookCaller(proj_b, "demo_backend", ["backend"])
        dist_info = caller.prepare_metadata_for_build_wheel(metadata_dir, {})
        recorded = commit_b.record_prepare(metadata_dir)
        print("prepared dist-info:", dist_info)
        print("artefacts:", sorted(os.listdir(metadata_dir)))
        print("recorded fallback kind:", recorded["fallback_kind"])

        print("\n### 4. Update backend content (same name/path, new content)")
        backend_file = os.path.join(proj_b, "backend", "demo_backend.py")
        with open(backend_file, "a", encoding="utf-8") as f:
            f.write("\n# intranet environment update\n")
        wheel_dir = os.path.join(workdir, "wheels")
        os.makedirs(wheel_dir)
        try:
            commit_b.call_hook("build_wheel", wheel_dir, {})
        except ProbeCommitmentError as error:
            print("Reported before running the hook:")
            for difference in error.differences:
                print("  -", difference)

        print("\n### Backend hooks actually invoked")
        with open(log_path, encoding="utf-8") as f:
            for line in f:
                call = json.loads(line)
                print(f"  {call['hook']}  <-  {call['backend']}")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    main()
