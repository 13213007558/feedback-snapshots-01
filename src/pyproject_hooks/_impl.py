import hashlib
import json
import os
import sys
import tempfile
import subprocess
from contextlib import contextmanager
from dataclasses import dataclass
from os.path import abspath
from os.path import join as pjoin
from typing import TYPE_CHECKING, Any, Iterator, Mapping, Optional, Sequence
import warnings

from ._in_process import _in_proc_script_path

if TYPE_CHECKING:
    from typing import Protocol

    class SubprocessRunner(Protocol):
        """A protocol for the subprocess runner."""

        def __call__(
            self,
            cmd: Sequence[str],
            cwd: Optional[str] = None,
            extra_environ: Optional[Mapping[str, str]] = None,
        ) -> None:
            ...


def write_json(obj: Mapping[str, Any], path: str, **kwargs) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, **kwargs)


def read_json(path: str) -> Mapping[str, Any]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


@dataclass(frozen=True)
class BuildReceipt:
    """A record of the artifact returned by a wheel build.

    Returned by :meth:`BuildBackendHookCaller.build_wheel` and
    :meth:`BuildBackendHookCaller.build_editable` when
    ``_return_receipt=True`` is passed.

    :ivar wheel: Name of the wheel written to the requested wheel directory.
    :ivar wheel_digest: SHA-256 digest of that wheel's contents.
    :ivar reused: Whether the wheel came from the metadata fallback instead
        of the build backend being invoked.
    :ivar reused_from: The metadata hook whose artifact was reused, or
        ``None`` when the build backend was invoked.
    :ivar source_basename: File name of the artifact that was reused.
    :ivar source_digest: Digest recorded at the metadata handoff for the
        reused artifact, or ``None``.
    :ivar reuse_skipped: Why an available metadata handoff was not reused,
        or ``None`` when reuse happened or was never offered.
    """

    wheel: str
    wheel_digest: str
    reused: bool
    reused_from: Optional[str] = None
    source_basename: Optional[str] = None
    source_digest: Optional[str] = None
    reuse_skipped: Optional[str] = None


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _make_receipt(wheel_directory: str, return_val: Mapping[str, Any]) -> BuildReceipt:
    """Build a receipt from the subprocess result and the copied wheel."""
    whl_name = return_val["wheel"]
    whl_path = pjoin(wheel_directory, whl_name)
    return BuildReceipt(
        wheel=whl_name,
        wheel_digest=_file_digest(whl_path),
        reused=bool(return_val.get("reused")),
        reused_from=return_val.get("reused_from"),
        source_basename=return_val.get("source_basename"),
        source_digest=return_val.get("source_digest"),
        reuse_skipped=return_val.get("reuse_skipped"),
    )


class BuildBackendWarning(UserWarning):
    """Will be emitted for every UserWarning emitted by the hook process."""


class BackendUnavailable(Exception):
    """Will be raised if the backend cannot be imported in the hook process."""

    def __init__(
        self,
        traceback: str,
        message: Optional[str] = None,
        backend_name: Optional[str] = None,
        backend_path: Optional[Sequence[str]] = None,
    ) -> None:
        # Preserving arg order for the sake of API backward compatibility.
        self.backend_name = backend_name
        self.backend_path = backend_path
        self.traceback = traceback or ""
        super().__init__(
            f"{message or 'Error while importing backend'}"
            + (f"\n\nTraceback:\n{self.traceback}" if self.traceback else "")
        )


class HookMissing(Exception):
    """Will be raised on missing hooks (if a fallback can't be used)."""

    def __init__(self, hook_name: str) -> None:
        super().__init__(hook_name)
        self.hook_name = hook_name


class UnsupportedOperation(Exception):
    """May be raised by build_sdist if the backend indicates that it can't."""

    def __init__(self, traceback: str) -> None:
        self.traceback = traceback


def default_subprocess_runner(
    cmd: Sequence[str],
    cwd: Optional[str] = None,
    extra_environ: Optional[Mapping[str, str]] = None,
) -> None:
    """The default method of calling the wrapper subprocess.

    This uses :func:`subprocess.run` under the hood.
    """
    env = os.environ.copy()
    if extra_environ:
        env.update(extra_environ)

    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def quiet_subprocess_runner(
    cmd: Sequence[str],
    cwd: Optional[str] = None,
    extra_environ: Optional[Mapping[str, str]] = None,
) -> None:
    """Call the subprocess while suppressing output.

    This uses :func:`subprocess.run` with `stdout=PIPE, stderr=STDOUT` under the hood.
    """
    env = os.environ.copy()
    if extra_environ:
        env.update(extra_environ)

    # Capturing output in case it fails (available on the exception object)
    subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=True,
    )


def norm_and_check(source_tree: str, requested: str) -> str:
    """Normalise and check a backend path.

    Ensure that the requested backend path is specified as a relative path,
    and resolves to a location under the given source tree.

    Return an absolute version of the requested path.
    """
    if os.path.isabs(requested):
        raise ValueError("paths must be relative")

    abs_source = os.path.abspath(source_tree)
    abs_requested = os.path.normpath(os.path.join(abs_source, requested))
    norm_source = os.path.normcase(abs_source)
    norm_requested = os.path.normcase(abs_requested)
    if os.path.commonpath([norm_source, norm_requested]) != norm_source:
        raise ValueError("paths must be inside source tree")

    return abs_requested


class BuildBackendHookCaller:
    """A wrapper to call the build backend hooks for a source directory."""

    def __init__(
        self,
        source_dir: str,
        build_backend: str,
        backend_path: Optional[Sequence[str]] = None,
        runner: Optional["SubprocessRunner"] = None,
        python_executable: Optional[str] = None,
    ) -> None:
        """
        :param source_dir: The source directory to invoke the build backend for
        :param build_backend: The build backend spec
        :param backend_path: Additional path entries for the build backend spec
        :param runner: The :ref:`subprocess runner <Subprocess Runners>` to use
        :param python_executable:
            The Python executable used to invoke the build backend
        """
        if runner is None:
            runner = default_subprocess_runner

        self.source_dir = abspath(source_dir)
        self.build_backend = build_backend
        if backend_path:
            backend_path = [norm_and_check(self.source_dir, p) for p in backend_path]
        self.backend_path = backend_path
        self._subprocess_runner = runner
        if not python_executable:
            python_executable = sys.executable
        self.python_executable = python_executable

    @contextmanager
    def subprocess_runner(self, runner: "SubprocessRunner") -> Iterator[None]:
        """A context manager for temporarily overriding the default
        :ref:`subprocess runner <Subprocess Runners>`.

        :param runner: The new subprocess runner to use within the context.

        .. warning::

            This context manager temporarily mutates the hook caller instance and
            is not thread-safe. Callers that need to run hooks concurrently
            should create separate :class:`BuildBackendHookCaller` instances, or
            provide the subprocess runner when constructing the caller.

        .. code-block:: python

            hook_caller = BuildBackendHookCaller(...)
            with hook_caller.subprocess_runner(quiet_subprocess_runner):
                ...
        """
        prev = self._subprocess_runner
        self._subprocess_runner = runner
        try:
            yield
        finally:
            self._subprocess_runner = prev

    def _supported_features(self) -> Sequence[str]:
        """Return the list of optional features supported by the backend."""
        return self._call_hook("_supported_features", {})

    def get_requires_for_build_wheel(
        self,
        config_settings: Optional[Mapping[str, Any]] = None,
    ) -> Sequence[str]:
        """Get additional dependencies required for building a wheel.

        :param config_settings: The configuration settings for the build backend
        :returns: A list of :pep:`dependency specifiers <508>`.

        .. admonition:: Fallback

            If the build backend does not defined a hook with this name, an
            empty list will be returned.
        """
        return self._call_hook(
            "get_requires_for_build_wheel", {"config_settings": config_settings}
        )

    def prepare_metadata_for_build_wheel(
        self,
        metadata_directory: str,
        config_settings: Optional[Mapping[str, Any]] = None,
        _allow_fallback: bool = True,
    ) -> str:
        """Prepare a ``*.dist-info`` folder with metadata for this project.

        :param metadata_directory: The directory to write the metadata to
        :param config_settings: The configuration settings for the build backend
        :param _allow_fallback:
            Whether to allow the fallback to building a wheel and extracting
            the metadata from it. Should be passed as a keyword argument only.

        :returns: Name of the newly created subfolder within
                  ``metadata_directory``, containing the metadata.

        .. admonition:: Fallback

            If the build backend does not define a hook with this name and
            ``_allow_fallback`` is truthy, the backend will be asked to build a
            wheel via the ``build_wheel`` hook and the dist-info extracted from
            that will be returned.
        """
        return self._call_hook(
            "prepare_metadata_for_build_wheel",
            {
                "metadata_directory": abspath(metadata_directory),
                "config_settings": config_settings,
                "_allow_fallback": _allow_fallback,
            },
        )

    def build_wheel(
        self,
        wheel_directory: str,
        config_settings: Optional[Mapping[str, Any]] = None,
        metadata_directory: Optional[str] = None,
        _return_receipt: bool = False,
    ) -> "str | BuildReceipt":
        """Build a wheel from this project.

        :param wheel_directory: The directory to write the wheel to
        :param config_settings: The configuration settings for the build backend
        :param metadata_directory: The directory to reuse existing metadata from
        :param _return_receipt:
            If true, return a :class:`BuildReceipt` describing which artifact
            was returned instead of just the wheel name. Should be passed as a
            keyword argument only.
        :returns:
            The name of the newly created wheel within ``wheel_directory``, or
            a :class:`BuildReceipt` when ``_return_receipt`` is true.

        .. admonition:: Interaction with fallback

            If the ``build_wheel`` hook was called in the fallback for
            :meth:`prepare_metadata_for_build_wheel`, the build backend would
            not be invoked. Instead, the previously built wheel will be copied
            to ``wheel_directory`` and the name of that file will be returned.

            Reuse is bound to the metadata handoff: the wheel is only reused
            when its contents still match the digest recorded while preparing
            the metadata. If it was replaced or removed, the build backend is
            called again and the receipt reports why reuse was skipped.
        """
        if metadata_directory is not None:
            metadata_directory = abspath(metadata_directory)
        wheel_path = abspath(wheel_directory)
        return_val = self._call_hook(
            "build_wheel",
            {
                "wheel_directory": wheel_path,
                "config_settings": config_settings,
                "metadata_directory": metadata_directory,
            },
        )
        if _return_receipt:
            return _make_receipt(wheel_path, return_val)
        return return_val["wheel"]

    def get_requires_for_build_editable(
        self,
        config_settings: Optional[Mapping[str, Any]] = None,
    ) -> Sequence[str]:
        """Get additional dependencies required for building an editable wheel.

        :param config_settings: The configuration settings for the build backend
        :returns: A list of :pep:`dependency specifiers <508>`.

        .. admonition:: Fallback

            If the build backend does not defined a hook with this name, an
            empty list will be returned.
        """
        return self._call_hook(
            "get_requires_for_build_editable", {"config_settings": config_settings}
        )

    def prepare_metadata_for_build_editable(
        self,
        metadata_directory: str,
        config_settings: Optional[Mapping[str, Any]] = None,
        _allow_fallback: bool = True,
    ) -> str:
        """Prepare a ``*.dist-info`` folder with metadata for this project.

        :param metadata_directory: The directory to write the metadata to
        :param config_settings: The configuration settings for the build backend
        :param _allow_fallback:
            Whether to allow the fallback to building a wheel and extracting
            the metadata from it. Should be passed as a keyword argument only.
        :returns: Name of the newly created subfolder within
                  ``metadata_directory``, containing the metadata.

        .. admonition:: Fallback

            If the build backend does not define a hook with this name and
            ``_allow_fallback`` is truthy, the backend will be asked to build a
            wheel via the ``build_editable`` hook and the dist-info
            extracted from that will be returned.
        """
        return self._call_hook(
            "prepare_metadata_for_build_editable",
            {
                "metadata_directory": abspath(metadata_directory),
                "config_settings": config_settings,
                "_allow_fallback": _allow_fallback,
            },
        )

    def build_editable(
        self,
        wheel_directory: str,
        config_settings: Optional[Mapping[str, Any]] = None,
        metadata_directory: Optional[str] = None,
        _return_receipt: bool = False,
    ) -> "str | BuildReceipt":
        """Build an editable wheel from this project.

        :param wheel_directory: The directory to write the wheel to
        :param config_settings: The configuration settings for the build backend
        :param metadata_directory: The directory to reuse existing metadata from
        :param _return_receipt:
            If true, return a :class:`BuildReceipt` describing which artifact
            was returned instead of just the wheel name. Should be passed as a
            keyword argument only.
        :returns:
            The name of the newly created wheel within ``wheel_directory``, or
            a :class:`BuildReceipt` when ``_return_receipt`` is true.

        .. admonition:: Interaction with fallback

            If the ``build_editable`` hook was called in the fallback for
            :meth:`prepare_metadata_for_build_editable`, the build backend
            would not be invoked. Instead, the previously built wheel will be
            copied to ``wheel_directory`` and the name of that file will be
            returned.

            Reuse is bound to the metadata handoff: the wheel is only reused
            when its contents still match the digest recorded while preparing
            the metadata. If it was replaced or removed, the build backend is
            called again and the receipt reports why reuse was skipped.
        """
        if metadata_directory is not None:
            metadata_directory = abspath(metadata_directory)
        wheel_path = abspath(wheel_directory)
        return_val = self._call_hook(
            "build_editable",
            {
                "wheel_directory": wheel_path,
                "config_settings": config_settings,
                "metadata_directory": metadata_directory,
            },
        )
        if _return_receipt:
            return _make_receipt(wheel_path, return_val)
        return return_val["wheel"]

    def get_requires_for_build_sdist(
        self,
        config_settings: Optional[Mapping[str, Any]] = None,
    ) -> Sequence[str]:
        """Get additional dependencies required for building an sdist.

        :returns: A list of :pep:`dependency specifiers <508>`.
        """
        return self._call_hook(
            "get_requires_for_build_sdist", {"config_settings": config_settings}
        )

    def build_sdist(
        self,
        sdist_directory: str,
        config_settings: Optional[Mapping[str, Any]] = None,
    ) -> str:
        """Build an sdist from this project.

        :returns:
            The name of the newly created sdist within ``sdist_directory``.
        """
        return self._call_hook(
            "build_sdist",
            {
                "sdist_directory": abspath(sdist_directory),
                "config_settings": config_settings,
            },
        )

    def _call_hook(self, hook_name: str, kwargs: Mapping[str, Any]) -> Any:
        extra_environ = {"_PYPROJECT_HOOKS_BUILD_BACKEND": self.build_backend}

        if self.backend_path:
            extra_environ["_PYPROJECT_HOOKS_BACKEND_PATH_JSON"] = json.dumps(
                self.backend_path
            )

        with tempfile.TemporaryDirectory() as td:
            hook_input = {"kwargs": kwargs}
            write_json(hook_input, pjoin(td, "input.json"), indent=2)

            # Run the hook in a subprocess
            with _in_proc_script_path() as script:
                python = self.python_executable
                self._subprocess_runner(
                    [python, abspath(str(script)), hook_name, td],
                    cwd=self.source_dir,
                    extra_environ=extra_environ,
                )

            data = read_json(pjoin(td, "output.json"))
            if data.get("unsupported"):
                raise UnsupportedOperation(data.get("traceback", ""))
            if data.get("no_backend"):
                raise BackendUnavailable(
                    data.get("traceback", ""),
                    message=data.get("backend_error", ""),
                    backend_name=self.build_backend,
                    backend_path=self.backend_path,
                )
            if data.get("hook_missing"):
                raise HookMissing(data.get("missing_hook_name") or hook_name)

            for w in data.get("warnings", []):
                warnings.warn_explicit(
                    message=w["message"],
                    category=BuildBackendWarning,
                    filename=w["filename"],
                    lineno=w["lineno"],
                )
            return data["return_val"]
