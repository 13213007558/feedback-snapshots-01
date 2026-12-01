"""Site-scoped, generation-pinned template lookup for one Mako process.

The scenario this module implements is the acceptance case from the task:

* several sites share one Mako process;
* every site has its own template tree and the same URI names
  (``base.mako`` skeleton, ``frag.mako`` fragment, ``widgets.mako``
  namespace) exist in every site;
* a render selects its include URI through a runtime variable, and the
  render also walks an ``<%inherit>`` chain and an ``<%namespace>``;
* one complete render must resolve *every* level through one explicit
  lookup scope belonging to that site and the generation the request
  started with;
* updating a site's template tree while a render is paused at its
  sub-template must not change the templates that in-flight render reads;
  the next request must use the new site version;
* an interleaved missing-file request from another site must fail cleanly
  and must never be able to see (or poison) the first site's caches;
* isolation is verified for both compiled-cache sources Mako has: the
  in-process ``TemplateLookup`` collection and the on-disk
  ``module_directory`` compiled modules (one private cache store per
  site/generation).

The public entry point for the verification is
:func:`run_acceptance_scenario`.  :func:`naive_shared_cache_leak_demo`
reproduces the unsafe configuration (one shared lookup / one shared
``module_directory`` with same-named URIs) as a control that proves the
checks have teeth.

The module is importable both from the repository checkout (the package
lives under ``examples/``) and from a copied review workspace; it only
depends on Mako and the Python standard library.
"""

from __future__ import annotations

import contextlib
import contextvars
import dataclasses
import os
import posixpath
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

# Allow ``import multisite`` when the script/test inserts this directory on
# sys.path while the Mako package itself is only importable from the repo
# root.  When Mako is already importable (editable install / cwd on path)
# this is a no-op.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from mako import exceptions  # noqa: E402
from mako import util as mako_util  # noqa: E402
from mako.lookup import TemplateLookup  # noqa: E402

# ---------------------------------------------------------------------------
# Fixture templates
# ---------------------------------------------------------------------------

MARKER_RE = re.compile(r"[A-Z][A-Z0-9]*(?:-(?:SKELETON|PAGE|WIDGET|FRAGALT|FRAG)-v\d+)")

SITE_LABEL = {"site_a": "A", "site_b": "B"}

#: Relpath -> template text for one site/version.  The four same-named
#: files are the skeleton (inheritance), the entry page, the runtime
#: selected fragment and the namespace module.  ``frag_alt.mako`` is a
#: second same-name-across-sites fragment used to prove that the runtime
#: variable choice stays inside the pinned scope.
def fixture_files(site_id: str, version: str) -> dict[str, str]:
    label = SITE_LABEL.get(site_id, site_id.upper())
    sub = f"@{label}@"
    ver = f"@{version}@"

    def render(text: str) -> str:
        return text.replace("@SITE@", label).replace("@VER@", version)

    return {
        "base.mako": render(
            """<!DOCTYPE html>
<html data-site="@SITE@" data-version="@VER@">
<head><title>@SITE@ skeleton @VER@</title></head>
<body class="skeleton">
<header class="skeleton-banner">@SITE@-SKELETON-@VER@</header>
${self.body()}
<footer class="skeleton-footer">@SITE@-SKELETON-FOOTER-@VER@</footer>
</body>
</html>
"""
        ),
        "page.mako": render(
            """<%inherit file="base.mako"/>
<%namespace file="widgets.mako" name="w"/>
<main class="page" data-site="@SITE@" data-version="@VER@">
  <h1>@SITE@-PAGE-@VER@</h1>
  <p class="namespace-level">${w.badge()}</p>
  <div class="dynamic-include-level">
    <%include file="${fragment}"/>
  </div>
</main>
"""
        ),
        "widgets.mako": render(
            """<%def name="badge()">
<span class="badge" data-site="@SITE@" data-version="@VER@">@SITE@-WIDGET-@VER@</span>
</%def>
"""
        ),
        "frag.mako": render(
            """<section class="fragment" data-site="@SITE@" data-version="@VER@">@SITE@-FRAG-@VER@</section>
"""
        ),
        "frag_alt.mako": render(
            """<section class="fragment-alt" data-site="@SITE@" data-version="@VER@">@SITE@-FRAGALT-@VER@</section>
"""
        ),
    }


def write_fixture_tree(templates_dir: Path, site_id: str, version: str) -> dict[str, Path]:
    """Write the same-named fixture tree and return relpath -> path."""
    templates_dir = Path(templates_dir)
    templates_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    for relpath, text in fixture_files(site_id, version).items():
        path = templates_dir / relpath
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written[relpath] = path
    return written


# ---------------------------------------------------------------------------
# Actual file-read tracing (audit hook + Mako source-read hook)
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class TraceEvent:
    seq: int
    wall: float
    thread_id: int
    phase: Optional[str]
    kind: str  # "open" | "template-source" | "resolution"
    path: Optional[str] = None
    mode: Optional[str] = None
    markers: tuple[str, ...] = ()
    site_id: Optional[str] = None
    generation: Optional[int] = None
    uri: Optional[str] = None
    stage: Optional[str] = None
    filename: Optional[str] = None
    error: Optional[str] = None
    directories: tuple[str, ...] = ()


class ReadTracer:
    """Collects ground-truth read evidence for one scenario session.

    Two channels are combined:

    * a CPython ``open`` audit hook records every read-mode ``open()``
      below the scenario work root (this also sees the import machinery
      loading on-disk compiled modules);
    * wrapping :func:`mako.util.read_file` records the template source
      reads Mako performs while compiling, together with the version
      markers found in the actual bytes read.

    Resolution decisions made by :class:`TracingTemplateLookup` are
    recorded as ``resolution`` events.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self.root: Optional[str] = None
        self.events: list[TraceEvent] = []
        self._tls = threading.local()

    def start(self, root: os.PathLike | str) -> None:
        with self._lock:
            self.root = os.path.realpath(os.fspath(root))
            self.events = []
            self._seq = 0

    def stop(self) -> None:
        with self._lock:
            self.root = None

    def mark(self) -> int:
        with self._lock:
            return self._seq

    @contextlib.contextmanager
    def phase(self, label: str):
        stack = getattr(self._tls, "stack", None)
        if stack is None:
            stack = self._tls.stack = []
        stack.append(label)
        try:
            yield
        finally:
            stack.pop()

    def _current_phase(self) -> Optional[str]:
        stack = getattr(self._tls, "stack", None)
        return stack[-1] if stack else None

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _under_root(self, path: str) -> bool:
        if self.root is None:
            return False
        return path == self.root or path.startswith(self.root + os.sep)

    def record_open(self, path: Any, mode: Any) -> None:
        try:
            if self.root is None:
                return
            raw = os.fspath(path)
            resolved = os.path.realpath(raw)
            if not self._under_root(resolved):
                return
            mode_text = mode if isinstance(mode, str) else ""
            # Only read opens; write/copy destinations are not reads.
            if "r" not in mode_text:
                return
            self.events.append(
                TraceEvent(
                    seq=self._next_seq(),
                    wall=time.time(),
                    thread_id=threading.get_ident(),
                    phase=self._current_phase(),
                    kind="open",
                    path=resolved,
                    mode=mode_text,
                )
            )
        except Exception:  # tracing must never break rendering
            pass

    def record_source_read(self, path: Any, data: Any) -> None:
        try:
            resolved = os.path.realpath(os.fspath(path))
            if self.root is not None and not self._under_root(resolved):
                return
            if isinstance(data, bytes):
                text = data.decode("utf-8", "ignore")
            else:
                text = str(data)
            markers = tuple(sorted(set(MARKER_RE.findall(text))))
            self.events.append(
                TraceEvent(
                    seq=self._next_seq(),
                    wall=time.time(),
                    thread_id=threading.get_ident(),
                    phase=self._current_phase(),
                    kind="template-source",
                    path=resolved,
                    markers=markers,
                )
            )
        except Exception:
            pass

    def record_resolution(
        self,
        lookup: "TracingTemplateLookup",
        uri: str,
        stage: str,
        filename: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        try:
            self.events.append(
                TraceEvent(
                    seq=self._next_seq(),
                    wall=time.time(),
                    thread_id=threading.get_ident(),
                    phase=self._current_phase(),
                    kind="resolution",
                    site_id=getattr(lookup, "site_id", None),
                    generation=getattr(lookup, "generation", None),
                    uri=uri,
                    stage=stage,
                    filename=os.path.realpath(filename) if filename else None,
                    error=error,
                    directories=tuple(
                        os.path.realpath(d) for d in lookup.directories
                    ),
                )
            )
        except Exception:
            pass

    def events_for_phase(self, phase: str, kind: Optional[str] = None) -> list[TraceEvent]:
        return [
            e
            for e in self.events
            if e.phase == phase and (kind is None or e.kind == kind)
        ]

    def source_reads(self, phase: str) -> list[TraceEvent]:
        return self.events_for_phase(phase, "template-source")


#: Process-wide tracer.  The audit hook and the read_file patch are
#: installed once; sessions are started/stopped per scenario run.
TRACER = ReadTracer()


def _install_audit_hook() -> None:
    def _audit_hook(event: str, args: tuple) -> None:
        if event == "open" and args:
            TRACER.record_open(args[0], args[1] if len(args) > 1 else "")

    try:
        sys.addaudithook(_audit_hook)
    except Exception:
        # Some embedded/review environments forbid audit hooks; the
        # resolution + source-read channels still provide evidence.
        pass


_install_audit_hook()

_orig_read_file = mako_util.read_file


def _traced_read_file(path: str, mode: str = "rb"):
    data = _orig_read_file(path, mode)
    TRACER.record_source_read(path, data)
    return data


mako_util.read_file = _traced_read_file


# ---------------------------------------------------------------------------
# Tracing lookup + per-render listener hook (deterministic interleaving)
# ---------------------------------------------------------------------------

_ACTIVE_LISTENER: "contextvars.ContextVar[Optional[ResolutionListener]]" = (
    contextvars.ContextVar("mako_multisite_listener", default=None)
)


class ResolutionListener:
    """Receives resolution callbacks for one pinned render."""

    def before_resolve(self, lookup: "TracingTemplateLookup", uri: str) -> None:
        pass

    def after_resolve(
        self,
        lookup: "TracingTemplateLookup",
        uri: str,
        template: Any,
        error: Optional[BaseException],
    ) -> None:
        pass


class TracingTemplateLookup(TemplateLookup):
    """A :class:`TemplateLookup` that records every URI resolution and
    forwards the call to the optional per-render listener.

    Generation lookups are created with ``filesystem_checks=False`` and
    point at an immutable snapshot directory, so their answer never changes
    underneath a render that pinned the generation.
    """

    def __init__(self, *args, site_id: Optional[str] = None,
                 generation: Optional[int] = None, tracer: ReadTracer = TRACER,
                 **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.site_id = site_id
        self.generation = generation
        self.tracer = tracer

    def get_template(self, uri: str):  # type: ignore[override]
        listener = _ACTIVE_LISTENER.get()
        self.tracer.record_resolution(self, uri, "start")
        if listener is not None:
            listener.before_resolve(self, uri)
        try:
            template = super().get_template(uri)
        except Exception as exc:  # record then let Mako wrap/raise
            self.tracer.record_resolution(
                self, uri, "error", error="%s: %s" % (type(exc).__name__, exc)
            )
            if listener is not None:
                listener.after_resolve(self, uri, None, exc)
            raise
        self.tracer.record_resolution(
            self, uri, "resolved", filename=getattr(template, "filename", None)
        )
        if listener is not None:
            listener.after_resolve(self, uri, template, None)
        return template


def _normalize_uri(uri: str) -> str:
    return posixpath.normpath(uri.replace("\\", "/").lstrip("/"))


class InterleaveAtSubtemplate(ResolutionListener):
    """Pause site A's in-flight render exactly when its runtime-selected
    sub-template (``frag.mako``) is about to be resolved, so the driver
    can update the live tree and fire site B's missing-file request while
    A is still inside the render.
    """

    def __init__(
        self,
        service: "MultiSiteTemplateService",
        site_id: str = "site_a",
        uri: str = "frag.mako",
        generation: int = 1,
    ) -> None:
        self.service = service
        self.site_id = site_id
        self.uri = _normalize_uri(uri)
        self.generation = generation
        self.at_subtemplate = threading.Event()
        self.release = threading.Event()
        self.fired = False
        self.observed: list[str] = []

    def before_resolve(self, lookup: TracingTemplateLookup, uri: str) -> None:
        if self.fired:
            return
        if (
            lookup.site_id == self.site_id
            and lookup.generation == self.generation
            and _normalize_uri(uri) == self.uri
        ):
            self.fired = True
            self.observed.append(uri)
            self.at_subtemplate.set()
            if not self.release.wait(timeout=60):
                raise RuntimeError("interleave hook was not released in time")


# ---------------------------------------------------------------------------
# Site service with generation-pinned scopes
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Generation:
    site_id: str
    number: int
    root: Path
    templates_dir: Path
    modules_dir: Optional[Path]
    lookup: TracingTemplateLookup

    @property
    def scope_id(self) -> str:
        cache = "disk" if self.modules_dir is not None else "memory"
        return f"{self.site_id}#gen-{self.number}/{cache}"


@dataclasses.dataclass
class SiteState:
    site_id: str
    live_dir: Path
    generations: list[Generation] = dataclasses.field(default_factory=list)

    @property
    def current(self) -> Generation:
        return self.generations[-1]


@dataclasses.dataclass
class RenderResult:
    html: str
    scope: "RenderScope"
    template_filename: Optional[str]


@dataclasses.dataclass
class RenderScope:
    service: "MultiSiteTemplateService"
    site_id: str
    generation: Generation

    def render(
        self,
        uri: str,
        data: Optional[dict[str, Any]] = None,
        listener: Optional[ResolutionListener] = None,
    ) -> RenderResult:
        data = dict(data or {})
        token = _ACTIVE_LISTENER.set(listener) if listener is not None else None
        try:
            # Resolve the entry template through the pinned generation
            # lookup ...
            template = self.generation.lookup.get_template(uri)
            # ... and pin the same collection on the Context for the whole
            # render, so every nested level (dynamic include / inherit /
            # namespace) reads along this exact scope.  The kwarg is the
            # Mako core render-scope hook added for this capability.
            html = template.render(scope_lookup=self.generation.lookup, **data)
            return RenderResult(
                html=html,
                scope=self,
                template_filename=getattr(template, "filename", None),
            )
        finally:
            if token is not None:
                _ACTIVE_LISTENER.reset(token)


class MultiSiteTemplateService:
    """Owns every site's live tree and its immutable generations.

    A generation snapshots the live template tree into a private directory
    and gives it a private :class:`TracingTemplateLookup` (plus an optional
    private ``module_directory`` for disk-compiled modules).  Renders pin
    a :class:`RenderScope` to one generation; :meth:`publish` (called after
    a template-tree update) creates the next generation and only affects
    subsequently started renders.
    """

    def __init__(self, work_dir: os.PathLike | str, cache_source: str = "disk",
                 tracer: ReadTracer = TRACER) -> None:
        if cache_source not in ("memory", "disk"):
            raise ValueError("cache_source must be 'memory' or 'disk'")
        self.work = Path(work_dir)
        self.live_root = self.work / "live"
        self.state_root = self.work / "state"
        self.cache_source = cache_source
        self.tracer = tracer
        self._lock = threading.RLock()
        self._sites: dict[str, SiteState] = {}
        self.live_root.mkdir(parents=True, exist_ok=True)
        self.state_root.mkdir(parents=True, exist_ok=True)

    # -- site / generation management -------------------------------------

    def seed_site(self, site_id: str, version: str = "v1") -> Generation:
        with self._lock:
            live_dir = self.live_root / site_id / "templates"
            write_fixture_tree(live_dir, site_id, version)
            state = SiteState(site_id=site_id, live_dir=live_dir)
            self._sites[site_id] = state
            return self._publish_locked(state, version)

    def update_site(self, site_id: str, version: str = "v2") -> Generation:
        """Rewrite the live template tree with a new version and publish
        a fresh generation.  In-flight scopes keep the old generation."""
        with self._lock:
            state = self._sites[site_id]
            write_fixture_tree(state.live_dir, site_id, version)
            # Make the update observable by coarse mtime checks as well
            # (the generation snapshot itself is content-addressed by
            # directory copy, so correctness does not depend on clock
            # granularity).
            now = time.time()
            for path in state.live_dir.glob("*.mako"):
                os.utime(path, (now + 1, now + 1))
            return self._publish_locked(state, version)

    def publish(self, site_id: str) -> Generation:
        with self._lock:
            return self._publish_locked(self._sites[site_id], None)

    def _publish_locked(self, state: SiteState, version: Optional[str]) -> Generation:
        number = len(state.generations) + 1
        gen_root = self.state_root / state.site_id / f"gen-{number}"
        templates_dir = gen_root / "templates"
        modules_dir: Optional[Path] = None
        if self.cache_source == "disk":
            modules_dir = gen_root / "modules"
            modules_dir.mkdir(parents=True, exist_ok=True)
        # Immutable snapshot of the live tree for this generation.
        if templates_dir.exists():
            shutil.rmtree(templates_dir)
        shutil.copytree(state.live_dir, templates_dir)
        lookup = TracingTemplateLookup(
            directories=[str(templates_dir)],
            module_directory=str(modules_dir) if modules_dir is not None else None,
            filesystem_checks=False,
            collection_size=-1,
            site_id=state.site_id,
            generation=number,
            tracer=self.tracer,
        )
        generation = Generation(
            site_id=state.site_id,
            number=number,
            root=gen_root,
            templates_dir=templates_dir,
            modules_dir=modules_dir,
            lookup=lookup,
        )
        state.generations.append(generation)
        return generation

    def begin(self, site_id: str) -> RenderScope:
        with self._lock:
            state = self._sites[site_id]
            return RenderScope(service=self, site_id=site_id,
                               generation=state.current)

    def render(
        self,
        site_id: str,
        uri: str,
        data: Optional[dict[str, Any]] = None,
        scope: Optional[RenderScope] = None,
        listener: Optional[ResolutionListener] = None,
    ) -> RenderResult:
        scope = scope or self.begin(site_id)
        return scope.render(uri, data=data, listener=listener)

    def site_names(self) -> list[str]:
        return sorted(self._sites)


# ---------------------------------------------------------------------------
# Naive unsafe control: shared lookup / shared compiled cache
# ---------------------------------------------------------------------------

def _temp_work_dir(prefix: str) -> Path:
    """Create a fresh scenario work directory under ``$TMPDIR``.

    The configured temp parent is created if missing so the CLI stays
    runnable when a review harness points ``TMPDIR`` at a not-yet-created
    directory.
    """
    tmp_base = os.environ.get("TMPDIR") or None
    if tmp_base is not None:
        os.makedirs(tmp_base, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=tmp_base))


def naive_shared_cache_leak_demo(work_dir: Optional[Path] = None) -> dict[str, Any]:
    """Reproduce the cross-site same-name collision with the naive setup.

    Two site source trees with identical URIs are compiled through two
    separate lookups that share one ``module_directory`` (the unsafe
    variant).  Because the on-disk module path is derived from the URI
    (``base.mako`` -> ``base.mako.py``), site B loads site A's compiled
    module when B's source mtime is not newer than the shared cache file.
    Returns the evidence; the caller (test/report) decides the assertion.
    """
    owns_root = work_dir is None
    root = Path(work_dir) if work_dir is not None else _temp_work_dir(
        "mako-naive-control-"
    )
    root.mkdir(parents=True, exist_ok=True)
    a_dir = root / "site_a" / "tpl"
    b_dir = root / "site_b" / "tpl"
    write_fixture_tree(a_dir, "site_a", "v1")
    write_fixture_tree(b_dir, "site_b", "v1")
    # Age B's sources so the shared-cache staleness test keeps A's module.
    old = 1_000_000_000
    for path in b_dir.glob("*.mako"):
        os.utime(path, (old, old))

    shared_cache = root / "shared-modules"
    shared_cache.mkdir()
    lookup_a = TemplateLookup(
        directories=[str(a_dir)], module_directory=str(shared_cache)
    )
    lookup_b = TemplateLookup(
        directories=[str(b_dir)], module_directory=str(shared_cache)
    )
    html_a = lookup_a.get_template("page.mako").render(fragment="frag.mako")
    html_b = lookup_b.get_template("page.mako").render(fragment="frag.mako")
    base_module = shared_cache / "base.mako.py"
    cache_text = base_module.read_text(encoding="utf-8", errors="ignore") if base_module.exists() else ""
    return {
        "root": str(root),
        "html_a": html_a,
        "html_b": html_b,
        "shared_base_module": str(base_module),
        "cache_contains_a_marker": "A-SKELETON-v1" in cache_text,
        "cache_contains_b_marker": "B-SKELETON-v1" in cache_text,
        "b_output_leaks_a": any(
            token in html_b
            for token in ("A-SKELETON-v1", "A-PAGE-v1", "A-WIDGET-v1", "A-FRAG-v1")
        ),
        "b_output_keeps_b": all(
            token in html_b
            for token in ("B-SKELETON-v1", "B-PAGE-v1", "B-WIDGET-v1", "B-FRAG-v1")
        ),
        "owns_root": owns_root,
    }


# ---------------------------------------------------------------------------
# Acceptance scenario
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclasses.dataclass
class ScenarioReport:
    cache_source: str
    work_dir: str
    checks: list[Check] = dataclasses.field(default_factory=list)
    steps: list[str] = dataclasses.field(default_factory=list)
    html: dict[str, str] = dataclasses.field(default_factory=dict)
    missing_error: Optional[str] = None
    control: Optional[dict[str, Any]] = None
    trace_events: list["TraceEvent"] = dataclasses.field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks)

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append(Check(name=name, ok=bool(ok), detail=detail))

    def step(self, text: str) -> None:
        self.steps.append(text)

    def render_text(self) -> str:
        lines: list[str] = []
        lines.append("=" * 78)
        lines.append(
            f"Mako multi-site lookup scope acceptance — cache source: "
            f"{self.cache_source}"
        )
        lines.append(f"work root: {self.work_dir}")
        lines.append("=" * 78)
        lines.append("\n[interleaving order]")
        for index, step in enumerate(self.steps, 1):
            lines.append(f"  {index:02d}. {step}")

        lines.append("\n[HTML evidence]")
        for key in ("warm_a", "warm_b", "a_inflight", "a_next_g2",
                    "a_next_alt", "b_after"):
            html = self.html.get(key)
            if html is None:
                continue
            compact = " ".join(html.split())
            lines.append(f"  -- {key}: {compact}")

        if self.missing_error:
            lines.append(f"\n[site B missing-file request]\n  {self.missing_error}")

        if self.control is not None:
            control = self.control
            lines.append("\n[hazard control: naive shared lookup + shared module_directory]")
            lines.append(f"  shared cache module: {control['shared_base_module']}")
            lines.append(f"  cache contains A marker: {control['cache_contains_a_marker']}")
            lines.append(f"  cache contains B marker: {control['cache_contains_b_marker']}")
            lines.append(f"  site B output leaks site A markers: {control['b_output_leaks_a']}")
            lines.append(f"  site B output keeps own markers: {control['b_output_keeps_b']}")

        lines.append("\n[checks]")
        passed = sum(1 for c in self.checks if c.ok)
        for check in self.checks:
            mark = "PASS" if check.ok else "FAIL"
            lines.append(f"  [{mark}] {check.name}")
            if not check.ok and check.detail:
                lines.append(f"         {check.detail}")
        lines.append(
            f"\nRESULT {self.cache_source}: {passed}/{len(self.checks)} checks passed — "
            f"{'PASS' if self.ok else 'FAIL'}"
        )

        lines.append("\n[resolution trace: uri -> selected file]")
        for event in self.trace_events:
            if event.kind != "resolution" or event.stage != "resolved":
                continue
            lines.append(
                f"  {event.site_id} gen-{event.generation} {event.uri} -> {event.filename}"
            )
        return "\n".join(lines)


def _mako_token(site_label: str, level: str, version: str) -> str:
    return f"{site_label}-{level}-{version}"


def run_acceptance_scenario(
    cache_source: str = "disk",
    work_dir: Optional[os.PathLike | str] = None,
    run_control: bool = True,
) -> ScenarioReport:
    """Run the full prompt acceptance sequence for one cache source.

    ``cache_source`` is ``"memory"`` (in-process collection / in-memory
    compiled modules) or ``"disk"`` (per-site, per-generation
    ``module_directory`` compiled caches).
    """
    if work_dir is None:
        work = _temp_work_dir(f"mako-multisite-{cache_source}-")
    else:
        work = Path(work_dir)
        work.mkdir(parents=True, exist_ok=True)

    TRACER.start(work)
    report = ScenarioReport(cache_source=cache_source, work_dir=str(work))
    service = MultiSiteTemplateService(work, cache_source=cache_source)

    def assert_tokens(prefix_html_key: str, html: str, expected: list[str],
                      forbidden: Optional[list[str]] = None,
                      check_prefix: str = "") -> None:
        for token in expected:
            report.check(
                f"{check_prefix}contains {token}",
                token in html,
                f"token {token!r} missing from {prefix_html_key}: "
                f"{' '.join(html.split())[:300]}",
            )
        for token in forbidden or []:
            report.check(
                f"{check_prefix}does not contain {token}",
                token not in html,
                f"forbidden token {token!r} leaked into {prefix_html_key}",
            )

    try:
        # ---- setup: two sites, same names, v1 trees ---------------------
        gen_a1 = service.seed_site("site_a", "v1")
        gen_b1 = service.seed_site("site_b", "v1")
        report.step(
            f"seeded site_a gen-{gen_a1.number} ({gen_a1.templates_dir}) and "
            f"site_b gen-{gen_b1.number} ({gen_b1.templates_dir})"
        )

        # Warm the caches.  Selecting the *alt* fragment here deliberately
        # leaves the same-named ``frag.mako`` unread in generation 1, so
        # the interleaved render below actually reads the sub-template
        # after the directory update (lazy resolution + pinned snapshot).
        with TRACER.phase("warmup"):
            warm_a = service.render(
                "site_a", "page.mako", data={"fragment": "frag_alt.mako"}
            )
            warm_b = service.render(
                "site_b", "page.mako", data={"fragment": "frag_alt.mako"}
            )
        report.html["warm_a"] = warm_a.html
        report.html["warm_b"] = warm_b.html
        assert_tokens(
            "warm_a", warm_a.html,
            [_mako_token("A", lv, "v1") for lv in
             ("PAGE", "SKELETON", "WIDGET", "FRAGALT")],
            check_prefix="warmup A v1: ",
        )
        assert_tokens(
            "warm_b", warm_b.html,
            [_mako_token("B", lv, "v1") for lv in
             ("PAGE", "SKELETON", "WIDGET", "FRAGALT")],
            check_prefix="warmup B v1: ",
        )
        report.step("warm renders populated both sites' compile caches")

        # ---- cache-source specific isolation evidence --------------------
        if cache_source == "disk":
            for site_id, label, other in (
                ("site_a", "A", "B"),
                ("site_b", "B", "A"),
            ):
                modules_dir = work / "state" / site_id / "gen-1" / "modules"
                report.check(
                    f"disk cache store exists for {site_id}",
                    modules_dir.is_dir(),
                    str(modules_dir),
                )
                for uri, level in (
                    ("base.mako", "SKELETON"),
                    ("page.mako", "PAGE"),
                    ("widgets.mako", "WIDGET"),
                    ("frag_alt.mako", "FRAGALT"),
                ):
                    module_file = modules_dir / (uri + ".py")
                    report.check(
                        f"compiled module written {site_id}/{uri}",
                        module_file.is_file(),
                        str(module_file),
                    )
                    if module_file.is_file():
                        cache_text = module_file.read_text(
                            encoding="utf-8", errors="ignore"
                        )
                        report.check(
                            f"cache {site_id}/{uri} keeps {label}-{level}-v1",
                            _mako_token(label, level, "v1") in cache_text,
                        )
                        report.check(
                            f"cache {site_id}/{uri} hides {other} markers",
                            f"{other}-" not in cache_text,
                            "same-named compiled cache crossed site boundary",
                        )
            report.step(
                "verified two private on-disk compiled cache stores "
                "(state/site_a/gen-1/modules, state/site_b/gen-1/modules)"
            )
        else:
            for site_id, label in (("site_a", "A"), ("site_b", "B")):
                scope = service.begin(site_id)
                collection = scope.generation.lookup._collection
                report.check(
                    f"memory cache collection holds {site_id} templates",
                    {"page.mako", "base.mako", "widgets.mako", "frag_alt.mako"}
                    <= set(collection),
                    f"keys={sorted(collection)}",
                )
                base_template = collection["base.mako"]
                report.check(
                    f"memory cache {site_id} base points at its own snapshot",
                    f"{os.sep}{site_id}{os.sep}gen-1{os.sep}templates{os.sep}base.mako"
                    in (base_template.filename or ""),
                    base_template.filename or "",
                )
            report.step("verified two private in-process TemplateLookup collections")

        # ---- the interleaved render of site A ---------------------------
        a_scope = service.begin("site_a")  # pinned to gen-1 before update
        hook = InterleaveAtSubtemplate(service, "site_a", "frag.mako", 1)
        a_box: dict[str, Any] = {}

        def _run_a() -> None:
            with TRACER.phase("a-inflight-gen1"):
                try:
                    a_box["result"] = a_scope.render(
                        "page.mako",
                        data={"fragment": "frag.mako"},
                        listener=hook,
                    )
                except BaseException as exc:  # propagated to main thread
                    a_box["error"] = exc

        a_thread = threading.Thread(target=_run_a, name="site-a-inflight", daemon=True)
        a_thread.start()
        if not hook.at_subtemplate.wait(timeout=30):
            raise RuntimeError("site A never reached the sub-template resolution")
        report.step(
            "site A render paused at runtime-selected sub-template "
            "frag.mako (skeleton + namespace already read from gen-1)"
        )
        mark_before_update = TRACER.mark()

        # (1) update site A's template directory before the sub-template is
        #     rendered, and publish generation 2 for future requests.
        with TRACER.phase("a-update-publish-g2"):
            gen_a2 = service.update_site("site_a", "v2")
        report.step(
            f"site A live template directory updated to v2; published "
            f"gen-{gen_a2.number} snapshot at {gen_a2.templates_dir}"
        )
        report.check(
            "A update publishes a distinct generation snapshot",
            gen_a2.number == 2
            and gen_a2.templates_dir != a_scope.generation.templates_dir
            and gen_a2.templates_dir.is_dir(),
        )

        # (2) interleave site B's missing-file request right now.
        b_missing_error: Optional[BaseException] = None
        with TRACER.phase("b-missing-request"):
            try:
                service.render(
                    "site_b",
                    "page.mako",
                    data={"fragment": "does-not-exist.mako"},
                )
            except BaseException as exc:  # expected lookup failure
                b_missing_error = exc
        report.missing_error = (
            f"{type(b_missing_error).__name__}: {b_missing_error}"
            if b_missing_error is not None
            else None
        )
        report.step(
            "interleaved site B request for missing fragment "
            "does-not-exist.mako -> "
            + (report.missing_error or "NO ERROR (unexpected)")
        )
        report.check(
            "site B missing file raises TemplateLookupException",
            isinstance(b_missing_error, exceptions.TemplateLookupException),
            repr(b_missing_error),
        )
        report.check(
            "missing-file error names the requested URI",
            b_missing_error is not None and "does-not-exist.mako" in str(b_missing_error),
            repr(b_missing_error),
        )

        # (3) release A's sub-template resolution; the pinned gen-1 scope
        #     must serve the original v1 selection.
        hook.release.set()
        a_thread.join(timeout=30)
        report.check("site A in-flight thread completed", not a_thread.is_alive())
        if "error" in a_box:
            raise a_box["error"]
        a_result: RenderResult = a_box["result"]
        report.html["a_inflight"] = a_result.html

        assert_tokens(
            "a_inflight",
            a_result.html,
            [_mako_token("A", lv, "v1") for lv in
             ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            forbidden=[_mako_token("A", lv, "v2") for lv in
                       ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            check_prefix="in-flight A (pinned gen-1): ",
        )
        report.step(
            "site A in-flight render completed on the originally selected "
            "v1 templates at every level"
        )

        # File-read proof for the in-flight A render.
        a_source_reads = TRACER.source_reads("a-inflight-gen1")
        a_mako_source_paths = [e.path for e in a_source_reads if e.path.endswith(".mako")]
        gen1_marker = os.path.realpath(
            str(work / "state" / "site_a" / "gen-1" / "templates")
        )
        report.check(
            "A in-flight template source reads all stay inside gen-1 snapshot",
            bool(a_mako_source_paths)
            and all(p.startswith(gen1_marker + os.sep) for p in a_mako_source_paths),
            "reads=" + repr(a_mako_source_paths),
        )
        a_frag_reads = [e for e in a_source_reads
                        if e.path and e.path.endswith(
                            os.path.join("site_a", "gen-1", "templates", "frag.mako")
                        )]
        report.check(
            "A sub-template frag.mako was actually read from gen-1 after the update",
            bool(a_frag_reads)
            and any("A-FRAG-v1" in e.markers for e in a_frag_reads)
            and all(e.seq > mark_before_update for e in a_frag_reads),
            "frag reads=" + repr([(e.path, e.markers, e.seq) for e in a_frag_reads]),
        )
        a_open_paths = [
            e.path for e in TRACER.events_for_phase("a-inflight-gen1", "open")
            if e.path and e.path.endswith(".mako")
        ]
        report.check(
            "A in-flight raw opens of .mako files stay in gen-1",
            all(p.startswith(gen1_marker + os.sep) for p in a_open_paths),
            repr(a_open_paths),
        )

        # B missing request must be confined to B's generation-1 scope.
        b_events = TRACER.events_for_phase("b-missing-request")
        b_all_paths = [e.path for e in b_events if e.path]
        b_resolutions = [e for e in b_events if e.kind == "resolution"]
        report.check(
            "B missing request never opened/read any site_a path",
            not any("site_a" in p for p in b_all_paths),
            repr(sorted(set(b_all_paths))),
        )
        report.check(
            "B missing resolution used only site_b gen-1 directories",
            all(
                any("site_b" in d and "gen-1" in d for d in e.directories)
                for e in b_resolutions
            )
            and any(e.uri == "does-not-exist.mako" and e.stage == "error"
                    for e in b_resolutions),
            repr([(e.uri, e.stage, e.directories, e.error) for e in b_resolutions]),
        )

        # ---- next A request must use A's new version (gen-2) -----------
        with TRACER.phase("a-next-g2"):
            a_next = service.render(
                "site_a", "page.mako", data={"fragment": "frag.mako"}
            )
        report.html["a_next_g2"] = a_next.html
        assert_tokens(
            "a_next_g2",
            a_next.html,
            [_mako_token("A", lv, "v2") for lv in
             ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            forbidden=[_mako_token("A", lv, "v1") for lv in
                       ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            check_prefix="next A request (gen-2): ",
        )
        a_next_reads = TRACER.source_reads("a-next-g2")
        a_next_paths = [e.path for e in a_next_reads if e.path.endswith(".mako")]
        gen2_marker = os.path.realpath(
            str(work / "state" / "site_a" / "gen-2" / "templates")
        )
        report.check(
            "next A request reads the gen-2 snapshot",
            bool(a_next_paths)
            and all(p.startswith(gen2_marker + os.sep) for p in a_next_paths),
            repr(a_next_paths),
        )
        report.step("next site A request rendered the updated v2 tree")

        # Runtime variable can also select the other same-scope fragment.
        with TRACER.phase("a-next-alt"):
            a_alt = service.render(
                "site_a", "page.mako", data={"fragment": "frag_alt.mako"}
            )
        report.html["a_next_alt"] = a_alt.html
        report.check(
            "runtime variable selects frag_alt in A gen-2",
            _mako_token("A", "FRAGALT", "v2") in a_alt.html
            and _mako_token("A", "FRAG", "v2") not in a_alt.html,
            " ".join(a_alt.html.split())[:300],
        )

        # ---- B after the interleaving must still be B's own v1 ----------
        with TRACER.phase("b-after"):
            b_after = service.render(
                "site_b", "page.mako", data={"fragment": "frag.mako"}
            )
        report.html["b_after"] = b_after.html
        assert_tokens(
            "b_after",
            b_after.html,
            [_mako_token("B", lv, "v1") for lv in
             ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            forbidden=[_mako_token("A", lv, "v1") for lv in
                       ("PAGE", "SKELETON", "WIDGET", "FRAG")]
            + [_mako_token("B", lv, "v2") for lv in
               ("PAGE", "SKELETON", "WIDGET", "FRAG")],
            check_prefix="B after interleaving (gen-1): ",
        )
        b_after_reads = TRACER.source_reads("b-after")
        b_after_paths = [e.path for e in b_after_reads if e.path.endswith(".mako")]
        b_gen1_marker = os.path.realpath(
            str(work / "state" / "site_b" / "gen-1" / "templates")
        )
        report.check(
            "B post-interleave reads stay in B gen-1 snapshot",
            all(p.startswith(b_gen1_marker + os.sep) for p in b_after_paths),
            repr(b_after_paths),
        )
        report.step("site B request after the interleaving still renders B v1")

        # ---- final cross-cache isolation for disk mode -------------------
        if cache_source == "disk":
            for site_id, label, other in (
                ("site_a", "A", "B"),
                ("site_b", "B", "A"),
            ):
                modules_dir = work / "state" / site_id / "gen-1" / "modules"
                for uri, level in (
                    ("base.mako", "SKELETON"),
                    ("frag.mako", "FRAG"),
                    ("widgets.mako", "WIDGET"),
                    ("page.mako", "PAGE"),
                ):
                    module_file = modules_dir / (uri + ".py")
                    if not module_file.is_file():
                        report.check(
                            f"final disk cache {site_id}/{uri} exists",
                            False, str(module_file),
                        )
                        continue
                    cache_text = module_file.read_text(
                        encoding="utf-8", errors="ignore"
                    )
                    report.check(
                        f"final cache {site_id}/{uri} is {label} {level} v1",
                        _mako_token(label, level, "v1") in cache_text,
                    )
                    report.check(
                        f"final cache {site_id}/{uri} has no {other} token",
                        f"{other}-" not in cache_text,
                    )
            # A gen-1 cache must remain the old v1 generation even though
            # gen-2 now serves new requests.
            a_gen1_base = work / "state" / "site_a" / "gen-1" / "modules" / "base.mako.py"
            a_gen2_base = work / "state" / "site_a" / "gen-2" / "modules" / "base.mako.py"
            report.check(
                "A gen-1 compiled cache retained v1 skeleton",
                a_gen1_base.is_file()
                and _mako_token("A", "SKELETON", "v1")
                in a_gen1_base.read_text(encoding="utf-8", errors="ignore"),
            )
            report.check(
                "A gen-2 compiled cache carries v2 skeleton",
                a_gen2_base.is_file()
                and _mako_token("A", "SKELETON", "v2")
                in a_gen2_base.read_text(encoding="utf-8", errors="ignore"),
            )

        if run_control:
            report.control = naive_shared_cache_leak_demo()
            report.check(
                "control: naive shared disk cache reproduces same-name leak",
                report.control["b_output_leaks_a"]
                and not report.control["b_output_keeps_b"],
                "the unsafe configuration must demonstrate the hazard; "
                "otherwise the scenario cannot detect it",
            )
        report.trace_events = list(TRACER.events)
        return report
    finally:
        TRACER.stop()


def run_all(cache_sources: tuple[str, ...] = ("memory", "disk")) -> list[ScenarioReport]:
    reports = []
    for source in cache_sources:
        reports.append(run_acceptance_scenario(source))
    return reports
