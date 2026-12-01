"""Cache key model, purpose scoping and provider-template versioning.

A fragment cache entry is identified by four coordinates:

``(purpose, fragment, provider_template, provider_revision)``

* *purpose* is the business use of the mail (``mail.public`` /
  ``mail.internal``).  A request only ever reads keys carrying its own
  purpose; the purpose is taken from the render context
  (``mail_purpose``), never from the template URI alone, because the
  shared parent template serves both sites through inheritance.
* *fragment* is the logical ``<%def>`` name.
* *provider_template* is the template that actually defines the cached
  fragment -- the template owning the ``Cache``/def wrapper that executes.
  For a def inherited from the shared parent this is the parent, even when
  the call originates in a child template.
* *provider_revision* is a content revision of that provider template
  (sha256 of the template source).  A cache-rule edit that only touches a
  child therefore changes only that child's direct fragment revision; the
  parent-provided inherited fragment keeps its revision and stays reusable.
"""

from __future__ import annotations

import hashlib
import inspect
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PURPOSE_PUBLIC = "mail.public"
PURPOSE_INTERNAL = "mail.internal"
PURPOSES = (PURPOSE_PUBLIC, PURPOSE_INTERNAL)

SITE_PURPOSE = {
    "public": PURPOSE_PUBLIC,
    "internal": PURPOSE_INTERNAL,
}
PURPOSE_SITE = {v: k for k, v in SITE_PURPOSE.items()}

KEY_SCHEME = "email-fragment"
_KEY_RE = re.compile(
    r"^email-fragment\|"
    r"purpose=(?P<purpose>[^|]+)\|"
    r"fragment=(?P<fragment>[^|]+)\|"
    r"provider=(?P<provider>[^|]+)\|"
    r"rev=(?P<rev>.+)$"
)

_DEF_TAG_RE = re.compile(r"<%def\s+name=\"([A-Za-z_][A-Za-z0-9_]*)")
_RULE_CONST_RE = re.compile(
    r"^\s*([A-Z0-9_]*CACHE_RULE[A-Z0-9_]*)\s*=\s*\"([^\"]*)\"",
    re.MULTILINE,
)


def build_key(
    purpose: str, fragment: str, provider: str, revision: str
) -> str:
    """Build the opaque-but-auditable cache key handed to the backend."""

    return (
        f"{KEY_SCHEME}|purpose={purpose}|fragment={fragment}"
        f"|provider={provider}|rev={revision}"
    )


def parse_key(key: str) -> dict[str, str] | None:
    """Parse a key produced by :func:`build_key`.

    Returns ``None`` for keys that do not belong to this purpose/version
    scheme (e.g. stock Mako ``render_<def>`` keys used by default usage).
    """

    match = _KEY_RE.match(key or "")
    if not match:
        return None
    return match.groupdict()


def location_here() -> str:
    """Return a compact ``file:line in function`` location for the caller."""

    frame = inspect.stack()[1]
    return f"{os.path.basename(frame.filename)}:{frame.lineno} in {frame.function}"


def capture_location(prefer_package: str = "email_fragment") -> str:
    """Capture the first meaningful business frame on the call stack.

    Frames inside the backend itself are skipped so that an invalidation
    record points at the business rule/service code that requested the
    invalidation rather than at the storage primitive.
    """

    stack = inspect.stack()
    for frame_info in stack[1:]:
        filename = frame_info.filename
        base = os.path.basename(filename)
        if prefer_package in filename and base != "backend.py":
            return f"{base}:{frame_info.lineno} in {frame_info.function}"
    for frame_info in stack[1:]:
        filename = frame_info.filename
        if filename.endswith(".py") and "mako" not in filename:
            return f"{os.path.basename(filename)}:{frame_info.lineno} in {frame_info.function}"
    frame_info = stack[1] if len(stack) > 1 else stack[0]
    return f"{os.path.basename(frame_info.filename)}:{frame_info.lineno}"


@dataclass(frozen=True)
class FragmentLocation:
    provider: str
    fragment: str
    lineno: int
    rule_const: str | None = None
    rule_value: str | None = None

    def render_location(self) -> str:
        return f"{self.provider}:{self.lineno} (<%def name=\"{self.fragment}\">)"


class ProviderVersionIndex:
    """Resolve the content revision of the template that provides a fragment.

    The revision is derived from the actual template source file, so a rule
    update that edits only the child template changes the revision of the
    child-provided fragment only.
    """

    def __init__(self, template_dir: str | os.PathLike[str]):
        self.template_dir = Path(template_dir)

    def template_path(self, provider_uri: str, filename: str | None = None) -> Path:
        if filename:
            return Path(filename)
        return self.template_dir / provider_uri

    def revision_for(self, provider: str, filename: str | None = None) -> str:
        path = self.template_path(provider, filename)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return f"sha256:{digest[:16]}"

    def rule_label(self, provider: str, filename: str | None = None) -> str | None:
        """Return the declared cache-rule stamp inside a template, if any."""

        path = self.template_path(provider, filename)
        text = path.read_text(encoding="utf-8")
        match = _RULE_CONST_RE.search(text)
        if match:
            return f"{match.group(1)}={match.group(2)}"
        return None


class FragmentCatalog:
    """Scan template sources for fragment definition and rule locations."""

    def __init__(self, template_dir: str | os.PathLike[str]):
        self.template_dir = Path(template_dir)
        self._locations: dict[tuple[str, str], FragmentLocation] = {}
        self.rescan()

    def rescan(self) -> None:
        self._locations.clear()
        for path in sorted(self.template_dir.glob("*.mako")):
            uri = path.name
            text = path.read_text(encoding="utf-8")
            rule_match = _RULE_CONST_RE.search(text)
            rule_const = rule_match.group(1) if rule_match else None
            rule_value = rule_match.group(2) if rule_match else None
            for lineno, line in enumerate(text.splitlines(), start=1):
                match = _DEF_TAG_RE.search(line)
                if match:
                    fragment = match.group(1)
                    self._locations[(uri, fragment)] = FragmentLocation(
                        provider=uri,
                        fragment=fragment,
                        lineno=lineno,
                        rule_const=rule_const,
                        rule_value=rule_value,
                    )

    def location_for(self, provider: str, fragment: str) -> FragmentLocation | None:
        return self._locations.get((provider, fragment))

    def recovery_location(self, provider: str, fragment: str) -> str:
        loc = self.location_for(provider, fragment)
        if loc is not None:
            return loc.render_location()
        return f"{provider}::{fragment}"


def fragment_key(context: Any, fragment: str) -> str:
    """Mako ``cache_key`` expression helper.

    Used as ``cache_key="${email_fragment_key(context, 'direct_banner')}"``.
    The helper derives the purpose from the active render context and the
    providing template from the ``local`` namespace's cache -- i.e. the
    template that owns the cached def currently executing.
    """

    purpose = context.get("mail_purpose") or context.get("email_purpose")
    if not purpose:
        raise ValueError(
            "fragment_key requires 'mail_purpose' in the render context "
            "(expected one of %r)" % (PURPOSES,)
        )
    if purpose not in PURPOSES:
        raise ValueError(f"unknown mail purpose {purpose!r}; expected one of {PURPOSES}")

    local = context.get("local")
    if local is None or getattr(local, "cache", None) is None:
        raise RuntimeError("fragment_key could not resolve the local template cache")
    template = local.cache.template
    provider = template.uri
    version_index = context.get("_email_fragment_version_index")
    if version_index is None:
        # Fallback for standalone usage: hash the template filename Mako knows.
        revision = ProviderVersionIndex(Path(template.filename).parent).revision_for(
            provider, template.filename
        )
    else:
        revision = version_index.revision_for(provider, template.filename)
    return build_key(purpose, fragment, provider, revision)
