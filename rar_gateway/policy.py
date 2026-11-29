"""Per-job approval gate for rarfile's external unpacker.

rarfile parses every RAR header in pure Python, so directory listing never
needs an external program.  Only *data extraction* may spawn a tool, and every
real subprocess goes through the single choke point
:func:`rarfile.backend.custom_popen` -- both the availability probe
(``ToolSetup.check``) and the extraction launch (``PipeReader`` /
``rar3_decompress``).

This module replaces that single function with an approval gate.  The gate is
bound to the *current job*: a tool that was merely detected (probe success) or
that was approved for an earlier job in the same process is never allowed to
launch unless the current job approves it.

Observability is split on purpose:

* probe events answer "does this executable exist / answer correctly?" and are
  purely historical capability facts;
* spawn events answer "did the current job actually start a process?" and are
  the only thing that proves current work used an external tool.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from rarfile import backend, format as _fm, stream as _sm
from rarfile.bits import RAR_FILE_PASSWORD, RAR_M0
from rarfile.errors import RarCannotExec
from rarfile.info import RarInfo

#: rarfile's preferred probe flag for each supported backend.
TOOL_BACKEND_FLAG = {
    "unrar": "unrar",
    "unar": "unar",
    "bsdtar": "bsdtar",
    "7z": "sevenzip",
    "7zz": "sevenzip",
}


@dataclass(frozen=True)
class ToolEvent:
    """One recorded interaction with an external tool.

    ``kind`` is ``"probe"`` for an availability check or ``"spawn"`` for a real
    extraction launch.  Probe records describe capability only; spawn records
    describe what the owning job actually executed.
    """

    kind: str
    tool: str
    cmd: tuple[str, ...]
    job_id: str | None
    allowed: bool
    reason: str


@dataclass
class JobPolicy:
    """Approval state for one unit of work.

    ``approved_tools`` is the allow-list of executables this job may *launch*.
    ``detectable_tools`` only controls what probes report, mirroring whether an
    executable is currently installed/working.  Detection never grants launch
    permission on its own.
    """

    job_id: str
    approved_tools: frozenset[str]
    detectable_tools: frozenset[str]
    events: list[ToolEvent] = field(default_factory=list)

    @classmethod
    def create(
        cls,
        job_id: str,
        approved_tools: Iterable[str],
        detectable_tools: Iterable[str] | None = None,
    ) -> "JobPolicy":
        approved = frozenset(approved_tools)
        detectable = frozenset(detectable_tools) if detectable_tools is not None else approved
        return cls(job_id=job_id, approved_tools=approved, detectable_tools=detectable)

    def probes(self) -> list[ToolEvent]:
        return [e for e in self.events if e.kind == "probe"]

    def spawns(self) -> list[ToolEvent]:
        return [e for e in self.events if e.kind == "spawn"]

    def spawn_count(self, tool: str | None = None) -> int:
        return sum(1 for e in self.spawns() if e.allowed and (tool is None or e.tool == tool))

    def denied_spawns(self) -> list[ToolEvent]:
        return [e for e in self.spawns() if not e.allowed]


def classify_member(info: RarInfo) -> str:
    """Classify a member by how its data can be obtained.

    Returns one of:

    * ``"directory"`` -- no data payload; listing/metadata only;
    * ``"direct"``    -- stored, unencrypted, non-redirect regular file that
      rarfile reads in pure Python via ``DirectReader`` (no external tool);
    * ``"external"``  -- compressed, encrypted, or redirected member whose
      bytes require an approved external tool.

    The predicate mirrors ``CommonParser.open`` exactly: a stored file is
    direct only when it is unencrypted and has no redirection.  An encrypted
    stored member (``compress_type == RAR_M0`` + password flag) is therefore
    still ``"external"``.
    """
    if info.is_dir():
        return "directory"
    if (
        info.compress_type == RAR_M0
        and (info.flags & RAR_FILE_PASSWORD) == 0
        and info.file_redir is None
        and info.is_file()
    ):
        return "direct"
    return "external"


def external_reason(info: RarInfo) -> str:
    """Human-readable explanation for why a member needs an external tool."""
    reasons = []
    if info.needs_password():
        reasons.append("encrypted")
    if info.compress_type != RAR_M0:
        reasons.append(f"compressed(method=0x{info.compress_type:x})")
    if info.file_redir is not None:
        reasons.append("redirected")
    if not info.is_file():
        reasons.append("non-regular")
    return ", ".join(reasons) or "external extraction"


class ToolGate:
    """Installs an approval-aware replacement for ``custom_popen``.

    The gate holds a stack of active jobs.  Every subprocess rarfile requests is
    classified as probe or spawn, recorded against the active job, and -- for a
    spawn -- rejected unless that job explicitly approves the executable.
    """

    def __init__(self, popen_factory):
        self._popen_factory = popen_factory
        self._jobs: list[JobPolicy] = []
        self._originals: dict[object, tuple[object, object]] = {}

    # -- installation ---------------------------------------------------
    # Modules that bind custom_popen/tool_setup via "from .backend import ...".
    # Patching backend alone is insufficient because those names are rebound in
    # each importing module's namespace.
    _PATCHED_MODULES = (backend, _fm, _sm)

    def install(self) -> "ToolGate":
        self._originals = {}
        for module in self._PATCHED_MODULES:
            self._originals[module] = (
                getattr(module, "custom_popen", None),
                getattr(module, "tool_setup", None),
            )
            if hasattr(module, "custom_popen"):
                module.custom_popen = self._guarded_popen
            if hasattr(module, "tool_setup"):
                module.tool_setup = self._tool_setup
        # Bypass rarfile's process-wide cached setup so each selection is
        # re-evaluated under the active job rather than reused from history.
        backend.CURRENT_SETUP = None
        return self

    def uninstall(self) -> None:
        for module, (orig_popen, orig_setup) in self._originals.items():
            if orig_popen is not None:
                module.custom_popen = orig_popen
            if orig_setup is not None:
                module.tool_setup = orig_setup
        backend.CURRENT_SETUP = None
        self._originals = {}

    def __enter__(self) -> "ToolGate":
        return self.install()

    def __exit__(self, *exc: object) -> None:
        self.uninstall()

    # -- job scoping ----------------------------------------------------
    @property
    def current(self) -> JobPolicy | None:
        return self._jobs[-1] if self._jobs else None

    def activate(self, policy: JobPolicy):
        self._jobs.append(policy)
        # Force rarfile to re-probe instead of trusting a prior job's cached
        # CURRENT_SETUP.
        backend.CURRENT_SETUP = None
        return _JobScope(self, policy)

    def _deactivate(self, policy: JobPolicy) -> None:
        if self._jobs and self._jobs[-1] is policy:
            self._jobs.pop()
        backend.CURRENT_SETUP = None

    # -- rarfile hooks --------------------------------------------------
    def _tool_setup(self, unrar: bool = True, unar: bool = True,
                    bsdtar: bool = True, sevenzip: bool = True,
                    force: bool = False):
        flags = {
            "unrar": unrar,
            "unar": unar,
            "sevenzip": sevenzip,
            "bsdtar": bsdtar,
        }
        job = self.current
        candidates: list[str] = []
        for tool, flag in TOOL_BACKEND_FLAG.items():
            if flags[flag] and tool not in candidates:
                candidates.append(tool)

        for tool in candidates:
            setup = backend.ToolSetup(self._config_for(tool))
            if setup.check():  # check() routes through _guarded_popen
                setup.executable = tool
                return setup
        raise RarCannotExec("Cannot find working tool under current job policy")

    @staticmethod
    def _config_for(tool: str):
        mapping = {
            "unrar": backend.UNRAR_CONFIG,
            "unar": backend.UNAR_CONFIG,
            "bsdtar": backend.BSDTAR_CONFIG,
            "7z": backend.SEVENZIP_CONFIG,
            "7zz": backend.SEVENZIP_CONFIG,
        }
        return mapping[tool]

    def _guarded_popen(self, cmd):
        cmd_tuple = tuple(cmd)
        tool = cmd_tuple[0] if cmd_tuple else "<empty>"
        kind = "probe" if _is_probe(cmd_tuple) else "spawn"
        job = self.current

        if kind == "probe":
            detectable = job is not None and tool in job.detectable_tools
            if job is not None:
                job.events.append(ToolEvent(
                    "probe", tool, cmd_tuple, job.job_id, detectable,
                    "detectable" if detectable else "not installed",
                ))
            if not detectable:
                raise RarCannotExec(f"{tool} not available")
            return self._popen_factory.for_probe(tool, cmd_tuple)

        # Real extraction launch: require an explicit current-job approval.
        if job is None:
            raise RarCannotExec("No active job: external launch refused")
        approved = tool in job.approved_tools
        if not approved:
            job.events.append(ToolEvent(
                "spawn", tool, cmd_tuple, job.job_id, False,
                "tool not approved for current job",
            ))
            raise RarCannotExec(
                f"job {job.job_id!r} has not approved external tool {tool!r}"
            )
        job.events.append(ToolEvent(
            "spawn", tool, cmd_tuple, job.job_id, True, "approved launch",
        ))
        return self._popen_factory.for_spawn(tool, cmd_tuple)


class _JobScope:
    def __init__(self, gate: ToolGate, policy: JobPolicy):
        self._gate = gate
        self._policy = policy

    def __enter__(self) -> JobPolicy:
        return self._policy

    def __exit__(self, *exc: object) -> None:
        self._gate._deactivate(self._policy)


def _is_probe(cmd: tuple[str, ...]) -> bool:
    """Detect rarfile's availability-check command lines.

    Identification is based on the probe arguments each backend config declares,
    not on the executable name (``7z`` vs ``7zz`` share the same ``i`` probe).
    """
    if not cmd:
        return False
    args = cmd[1:]
    return (
        tuple(args) == ("-inul", "-?")          # unrar check_cmd
        or tuple(args) == ("-version",)         # unar check_cmd
        or tuple(args) == ("--version",)        # bsdtar/tar check_cmd
        or tuple(args) == ("i",)                # 7z / 7zz check_cmd
    )
