"""Optional probe commitments for build frontends.

A *probe* inspects the build backend in a short-lived subprocess, without
running any build hook, and records:

* the backend that was actually imported (module, object and origin files),
* the hooks it exposes and the fallbacks its missing hooks would trigger, and
* a fingerprint of the in-tree backend code.

A :class:`ProbeCommitment` is the promise captured from such a probe. Before a
selected hook is executed in the real hook subprocess, :meth:`verify` runs the
probe again and reports every mismatch *before* the hook can run. This matters
in intranet build environments where an update may keep the same module name or
relative ``backend-path`` while pointing at different content.

Nothing here is imported by :mod:`pyproject_hooks` itself. A frontend that does
not use probe commitments keeps exactly the same dependencies and behaviour.
"""

import json
import os
import sys
import tempfile
from os.path import abspath
from os.path import join as pjoin
from typing import TYPE_CHECKING, Any, List, Mapping, Optional, Sequence

from .._impl import (
    BackendUnavailable,
    BuildBackendHookCaller,
    read_json,
    write_json,
)
from .._in_process._in_process import WHEEL_BUILT_MARKER
from ._resources import _probe_script_path

if TYPE_CHECKING:
    from .._impl import SubprocessRunner


class ProbeCommitmentError(Exception):
    """Raised when a backend no longer matches a previously captured probe.

    The mismatch is reported before any build hook is executed.
    """

    def __init__(self, differences: Sequence[str]) -> None:
        self.differences = list(differences)
        super().__init__(
            "Build backend no longer matches the captured probe commitment; "
            "refusing to run the hook before re-probing:\n  - "
            + "\n  - ".join(self.differences)
        )


def _run_probe_snapshot(
    source_dir: str,
    build_backend: str,
    backend_path: Optional[Sequence[str]],
    runner: "SubprocessRunner",
    python_executable: str,
) -> Mapping[str, Any]:
    """Run the probe subprocess and return its snapshot as a mapping."""
    extra_environ = {"_PYPROJECT_HOOKS_BUILD_BACKEND": build_backend}
    if backend_path:
        extra_environ["_PYPROJECT_HOOKS_BACKEND_PATH_JSON"] = json.dumps(
            list(backend_path)
        )

    with tempfile.TemporaryDirectory() as td:
        write_json({"kwargs": {}}, pjoin(td, "input.json"))
        with _probe_script_path() as script:
            runner(
                [python_executable, abspath(str(script)), td],
                cwd=abspath(source_dir),
                extra_environ=extra_environ,
            )
        return read_json(pjoin(td, "output.json"))


def probe_backend(
    source_dir: str,
    build_backend: str,
    backend_path: Optional[Sequence[str]] = None,
    runner: Optional["SubprocessRunner"] = None,
    python_executable: Optional[str] = None,
) -> "ProbeCommitment":
    """Probe a backend in a subprocess and capture a commitment to it.

    The arguments mirror :class:`~pyproject_hooks.BuildBackendHookCaller`, so a
    commitment can be captured from the same values a frontend would use to
    build the project.
    """
    caller = BuildBackendHookCaller(
        source_dir,
        build_backend,
        backend_path=backend_path,
        runner=runner,
        python_executable=python_executable or sys.executable,
    )
    snapshot = _run_probe_snapshot(
        caller.source_dir,
        caller.build_backend,
        caller.backend_path,
        caller._subprocess_runner,
        caller.python_executable,
    )
    if snapshot.get("no_backend"):
        raise BackendUnavailable(
            snapshot.get("traceback", ""),
            message="Error while importing backend during probe",
            backend_name=caller.build_backend,
            backend_path=caller.backend_path,
        )
    return ProbeCommitment(caller, snapshot)


class ProbeCommitment:
    """A reusable, verifiable record of one backend probe."""

    def __init__(
        self,
        hook_caller: BuildBackendHookCaller,
        snapshot: Mapping[str, Any],
    ) -> None:
        self.hook_caller = hook_caller
        self.snapshot = dict(snapshot)
        # Result of the prepare phase, recorded once metadata has been produced.
        self.prepare_result: Optional[Mapping[str, Any]] = None

    # -- introspection -----------------------------------------------------

    @property
    def available_hooks(self) -> List[str]:
        return list(self.snapshot["capabilities"]["available_hooks"])

    @property
    def fallbacks(self) -> Mapping[str, Optional[str]]:
        return dict(self.snapshot["capabilities"]["fallbacks"])

    @property
    def backend_repr(self) -> str:
        return self.snapshot["backend_repr"]

    def expects_fallback(self, hook_name: str) -> Optional[str]:
        """Return the fallback kind predicted for ``hook_name``.

        ``None`` means the backend defines the hook itself (no fallback).
        Otherwise a string such as ``"build_wheel"`` or ``"empty_list"`` is
        returned.
        """
        return self.snapshot["capabilities"]["fallbacks"].get(hook_name)

    # -- prepare-phase recording ------------------------------------------

    def record_prepare(
        self,
        metadata_directory: str,
        hook_name: str = "prepare_metadata_for_build_wheel",
    ) -> Mapping[str, Any]:
        """Record what a metadata-preparation phase actually produced.

        This should be called after a successful
        :meth:`~pyproject_hooks.BuildBackendHookCaller.prepare_metadata_for_build_wheel`
        (or the editable equivalent). It captures whether metadata came from a
        real hook or from the build-a-wheel fallback, alongside the produced
        ``.dist-info`` directory and wheel, so a later verification can confirm
        those artefacts are still consistent with the backend in use.
        """
        metadata_directory = abspath(metadata_directory)
        used_fallback = self.expects_fallback(hook_name) is not None
        marker = pjoin(metadata_directory, WHEEL_BUILT_MARKER)
        wheels = sorted(
            name
            for name in os.listdir(metadata_directory)
            if name.endswith(".whl")
        ) if os.path.isdir(metadata_directory) else []
        dist_infos = sorted(
            name
            for name in os.listdir(metadata_directory)
            if name.endswith(".dist-info")
        ) if os.path.isdir(metadata_directory) else []

        result = {
            "hook_name": hook_name,
            "used_fallback": used_fallback,
            "fallback_kind": self.expects_fallback(hook_name),
            "wheel_marker_present": os.path.isfile(marker),
            "wheels": wheels,
            "dist_info": dist_infos,
            "metadata_directory": metadata_directory,
        }
        self.prepare_result = result
        return result

    # -- verification ------------------------------------------------------

    def verify(self) -> None:
        """Re-probe and raise :class:`ProbeCommitmentError` on any mismatch.

        Compares the backend actually reachable now against the captured probe
        (identity, code fingerprint and capabilities) and, if metadata was
        prepared, the recorded prepare-phase fallback and artefacts.
        """
        current = _run_probe_snapshot(
            self.hook_caller.source_dir,
            self.hook_caller.build_backend,
            self.hook_caller.backend_path,
            self.hook_caller._subprocess_runner,
            self.hook_caller.python_executable,
        )
        differences = _diff_snapshots(self.snapshot, current)
        if self.prepare_result is not None:
            differences.extend(
                _diff_prepare_result(self.prepare_result, current)
            )
        if differences:
            raise ProbeCommitmentError(differences)

    # -- guarded execution -------------------------------------------------

    def call_hook(self, hook_name: str, *args: Any, **kwargs: Any) -> Any:
        """Verify the commitment, then call ``hook_name`` if it still holds.

        The positional/keyword arguments are forwarded unchanged to the
        corresponding method on :class:`~pyproject_hooks.BuildBackendHookCaller`.
        A mismatch raises :class:`ProbeCommitmentError` before the hook
        subprocess is started.
        """
        self.verify()
        return getattr(self.hook_caller, hook_name)(*args, **kwargs)


def _diff_snapshots(
    captured: Mapping[str, Any], current: Mapping[str, Any]
) -> List[str]:
    differences: List[str] = []

    if current.get("no_backend"):
        differences.append(
            "backend %r is no longer importable in the hook environment"
            % captured.get("backend_module")
        )
        return differences

    for key in ("backend_spec", "backend_module", "backend_object", "backend_repr"):
        if captured.get(key) != current.get(key):
            differences.append(
                f"{key} changed: {captured.get(key)!r} -> {current.get(key)!r}"
            )

    if captured.get("resolved_backend_path") != current.get("resolved_backend_path"):
        differences.append(
            "resolved backend-path changed: "
            f"{captured.get('resolved_backend_path')!r} -> "
            f"{current.get('resolved_backend_path')!r}"
        )

    captured_files = captured.get("fingerprint", {}).get("files", {})
    current_files = current.get("fingerprint", {}).get("files", {})
    if captured_files != current_files:
        captured_set = set(captured_files)
        current_set = set(current_files)
        for path in sorted(captured_set - current_set):
            differences.append(f"backend file disappeared: {path}")
        for path in sorted(current_set - captured_set):
            differences.append(f"new backend file appeared: {path}")
        for path in sorted(captured_set & current_set):
            if captured_files[path] != current_files[path]:
                differences.append(f"backend file content changed: {path}")

    captured_caps = captured.get("capabilities", {})
    current_caps = current.get("capabilities", {})
    if captured_caps.get("available_hooks") != current_caps.get("available_hooks"):
        differences.append(
            "available hooks changed: "
            f"{captured_caps.get('available_hooks')!r} -> "
            f"{current_caps.get('available_hooks')!r}"
        )
    if captured_caps.get("fallbacks") != current_caps.get("fallbacks"):
        differences.append(
            "hook fallback behaviour changed: "
            f"{captured_caps.get('fallbacks')!r} -> {current_caps.get('fallbacks')!r}"
        )
    if (
        captured_caps.get("supported_features")
        != current_caps.get("supported_features")
    ):
        differences.append(
            "supported features changed: "
            f"{captured_caps.get('supported_features')!r} -> "
            f"{current_caps.get('supported_features')!r}"
        )

    return differences


def _diff_prepare_result(
    prepare_result: Mapping[str, Any], current: Mapping[str, Any]
) -> List[str]:
    differences: List[str] = []
    hook_name = prepare_result["hook_name"]
    fallback_now = current.get("capabilities", {}).get("fallbacks", {}).get(hook_name)

    if prepare_result["used_fallback"] != (fallback_now is not None):
        differences.append(
            f"prepare-phase fallback for {hook_name!r} no longer matches: "
            f"recorded used_fallback={prepare_result['used_fallback']!r}, "
            f"current fallback={fallback_now!r}"
        )
    elif prepare_result["fallback_kind"] != fallback_now:
        differences.append(
            f"prepare-phase fallback kind for {hook_name!r} changed: "
            f"{prepare_result['fallback_kind']!r} -> {fallback_now!r}"
        )

    if prepare_result["used_fallback"]:
        metadata_directory = prepare_result["metadata_directory"]
        marker = pjoin(metadata_directory, WHEEL_BUILT_MARKER)
        if prepare_result["wheel_marker_present"] and not os.path.isfile(marker):
            differences.append(
                f"wheel-built marker {marker!r} from the prepare fallback is missing"
            )
        existing_wheels = (
            sorted(
                name
                for name in os.listdir(metadata_directory)
                if name.endswith(".whl")
            )
            if os.path.isdir(metadata_directory)
            else []
        )
        if existing_wheels != prepare_result["wheels"]:
            differences.append(
                "wheels produced by the prepare fallback changed: "
                f"{prepare_result['wheels']!r} -> {existing_wheels!r}"
            )

    return differences
