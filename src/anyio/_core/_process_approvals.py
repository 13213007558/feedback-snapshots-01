from __future__ import annotations

import os
from collections.abc import Collection, Mapping, Sequence
from subprocess import CompletedProcess  # noqa: TC001
from types import MappingProxyType
from typing import Any

from ..abc import Process  # noqa: TC001
from ._subprocesses import StrOrBytesPath, open_process, run_process
from ._synchronization import Lock

__all__ = (
    "ManagedProcessLauncher",
    "ProcessApproval",
    "ProcessApprovalRevoked",
)


class ProcessApprovalRevoked(RuntimeError):
    """
    Raised when a managed process is launched with a revoked
    :class:`ProcessApproval`.

    A revoked approval never reaches the underlying subprocess entry point, so
    no process is started for it.
    """


class ProcessApproval:
    """
    The single approved copy of a managed process's working directory and
    environment.

    An approval is created by :meth:`ManagedProcessLauncher.prepare` from the
    configuration that is actually effective at preparation time. Both the
    directory and the environment mapping are frozen copies: later changes to
    the service default directory, to the inherited environment source, or to
    the caller's override mapping cannot alter an already prepared approval.

    Call :meth:`revoke` to withdraw the approval. Revocation is permanent and
    is enforced at the launch boundary, including for a launch that is still
    queued behind another delivery.
    """

    def __init__(self, *, cwd: StrOrBytesPath | None, env: Mapping[str, str]) -> None:
        self._cwd = cwd
        self._env: Mapping[str, str] = MappingProxyType(dict(env))
        self._revoked = False

    @property
    def cwd(self) -> StrOrBytesPath | None:
        """The frozen working directory the approved process must start in."""
        return self._cwd

    @property
    def env(self) -> Mapping[str, str]:
        """The frozen environment mapping the approved process must receive."""
        return self._env

    @property
    def revoked(self) -> bool:
        """Whether this approval has been revoked."""
        return self._revoked

    def revoke(self) -> None:
        """
        Revoke this approval.

        Any subsequent attempt to launch with this approval raises
        :class:`ProcessApprovalRevoked` before the subprocess entry point is
        called.
        """
        self._revoked = True

    def require_active(self) -> None:
        """Raise :class:`ProcessApprovalRevoked` if this approval is revoked."""
        if self._revoked:
            raise ProcessApprovalRevoked(
                f"The process approval bound to cwd={self._cwd!r} was revoked"
            )


class ManagedProcessLauncher:
    """
    Governed launch path for a service that opens short-lived conversion
    processes with AnyIO.

    The launcher resolves the actually effective directory and environment when
    an approval is prepared. The directory is the per-request ``cwd`` or the
    service-wide :attr:`default_cwd`; the environment consists of a small
    allowlist of entries inherited from ``environment_source`` (the parent
    process environment by default) merged with the request's explicit
    ``env`` overrides, with overrides taking precedence.

    Every managed launch then goes through one of AnyIO's two public subprocess
    entries, :func:`anyio.run_process` (via :meth:`run_process`) or
    :func:`anyio.open_process` (via :meth:`open_process`), and is started with
    the approval's frozen ``cwd`` and ``env`` only. A single launch slot
    serializes the launch handoff so that an approval queued behind a blocked
    delivery can be revoked before the real backend call.

    The original :func:`anyio.run_process` and :func:`anyio.open_process`
    entries are not modified: calling them with ``env=None`` still inherits
    the complete parent environment.

    :param default_cwd: service-wide working directory used when a request does
        not provide its own ``cwd``.
    :param inherited_names: names of environment entries copied from the
        inheritance source. Entries absent from the source are skipped.
    :param environment_source: mapping the allowed inherited entries are read
        from. Defaults to :data:`os.environ`, so mutating the process
        environment between preparation and launch is observable only by
        approvals prepared afterwards.
    """

    def __init__(
        self,
        *,
        default_cwd: StrOrBytesPath | None = None,
        inherited_names: Collection[str] = (),
        environment_source: Mapping[str, str] | None = None,
    ) -> None:
        self._default_cwd = default_cwd
        self._inherited_names = tuple(inherited_names)
        self._environment_source: Mapping[str, str] = (
            os.environ if environment_source is None else environment_source
        )
        self._launch_lock = Lock()
        self._queued_launches = 0

    @property
    def default_cwd(self) -> StrOrBytesPath | None:
        """
        The current service default working directory.

        Changing this value affects only approvals prepared after the change;
        already prepared approvals keep their frozen directory.
        """
        return self._default_cwd

    @default_cwd.setter
    def default_cwd(self, value: StrOrBytesPath | None) -> None:
        self._default_cwd = value

    @property
    def inherited_names(self) -> tuple[str, ...]:
        """The environment entry names allowed to be inherited."""
        return self._inherited_names

    @property
    def queued_launches(self) -> int:
        """Number of launch calls currently waiting for the launch slot."""
        return self._queued_launches

    def prepare(
        self,
        *,
        cwd: StrOrBytesPath | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ProcessApproval:
        """
        Freeze the effective directory and environment for one conversion
        request and return its :class:`ProcessApproval`.

        :param cwd: per-request working directory. When ``None``, the launcher's
            :attr:`default_cwd` is used.
        :param env: explicit environment overrides merged on top of the
            allowlisted inherited entries. The mapping is copied immediately, so
            the caller may keep mutating it afterwards without affecting the
            approval.
        """
        effective_cwd = self._default_cwd if cwd is None else cwd
        resolved_env: dict[str, str] = {}
        for name in self._inherited_names:
            try:
                resolved_env[name] = self._environment_source[name]
            except KeyError:
                continue

        if env is not None:
            resolved_env.update(env)

        return ProcessApproval(cwd=effective_cwd, env=resolved_env)

    async def _acquire_launch_slot(self, approval: ProcessApproval) -> None:
        approval.require_active()
        self._queued_launches += 1
        lock_held = False
        try:
            await self._launch_lock.acquire()
            lock_held = True
            self._queued_launches -= 1
            # Re-check after queueing: the approval may have been revoked while
            # this launch waited for the slot, before the backend call.
            approval.require_active()
        except BaseException:
            if lock_held:
                self._launch_lock.release()
            else:
                self._queued_launches -= 1
            raise

    async def run_process(
        self,
        approval: ProcessApproval,
        command: StrOrBytesPath | Sequence[StrOrBytesPath],
        **kwargs: Any,
    ) -> CompletedProcess[bytes]:
        """
        Run a conversion command through :func:`anyio.run_process` using only
        the frozen parameters of ``approval``.

        Any ``cwd`` or ``env`` supplied in ``kwargs`` is replaced by the
        approval's frozen values so a managed process can only start from the
        approved copy.

        :raises ProcessApprovalRevoked: if the approval is revoked before the
            launch reaches the subprocess entry point.
        """
        await self._acquire_launch_slot(approval)
        try:
            kwargs["cwd"] = approval.cwd
            kwargs["env"] = dict(approval.env)
            return await run_process(command, **kwargs)
        finally:
            self._launch_lock.release()

    async def open_process(
        self,
        approval: ProcessApproval,
        command: StrOrBytesPath | Sequence[StrOrBytesPath],
        **kwargs: Any,
    ) -> Process:
        """
        Open a conversion process through :func:`anyio.open_process` using only
        the frozen parameters of ``approval``.

        As with :meth:`run_process`, any caller-supplied ``cwd`` or ``env`` is
        replaced by the approval's frozen values. The launch slot is released
        once the process handle has been created; the caller owns the returned
        process's lifecycle (typically via ``async with``).

        :raises ProcessApprovalRevoked: if the approval is revoked before the
            launch reaches the subprocess entry point.
        """
        await self._acquire_launch_slot(approval)
        try:
            kwargs["cwd"] = approval.cwd
            kwargs["env"] = dict(approval.env)
            process = await open_process(command, **kwargs)
        except BaseException:
            self._launch_lock.release()
            raise
        else:
            self._launch_lock.release()
            return process
