# Copyright 2026 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Optional external link manifest for rendered READMEs.

A package index may need to export the links that remain visible in a
rendered README before the release description is handed to an external
index. ``LinkManifest`` collects those final links -- after reference
nodes have been expanded and cleaning has dropped anything disallowed --
for every source the caller registers. The full per-source record is
kept for internal diagnostics, while ``external_summary()`` produces the
manifest that may leave the system. Both reconcile with the published
HTML because they are recorded from the exact string the render entry
points return.
"""

from collections import Counter
from html.parser import HTMLParser

#: Scope for sources whose links may be exported to external indexes.
SCOPE_EXTERNAL = "external"

#: Scope for sources retained for internal diagnostics only. Their
#: addresses never appear in the external summary.
SCOPE_INTERNAL = "internal"

_SCOPES = frozenset({SCOPE_EXTERNAL, SCOPE_INTERNAL})

#: Source name used when a render call does not provide one.
DEFAULT_SOURCE = "<default>"


class _LinkExtractor(HTMLParser):
    """Collects ``href`` values of ``<a>`` tags, in document order."""

    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        if tag != "a":
            return
        for name, value in attrs:
            if name == "href" and value:
                self.hrefs.append(value)

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        self.handle_starttag(tag, attrs)


def extract_links(html: str) -> list[str]:
    """Return the address of every link visible in *html*, in order.

    This is the same extraction the manifest records, so callers can
    reconcile the manifest against the published HTML.
    """
    extractor = _LinkExtractor()
    extractor.feed(html)
    extractor.close()
    return extractor.hrefs


class LinkManifest:
    """Records the final visible links of rendered README sources.

    Each source is registered with a scope: ``SCOPE_EXTERNAL`` sources
    may be exported to an external index, while ``SCOPE_INTERNAL``
    sources are retained for internal diagnostics only and are never
    included in the external summary.
    """

    def __init__(self) -> None:
        self._scopes: dict[str, str] = {}
        self._links: dict[str, list[str]] = {}

    def register_source(
        self, source: str, scope: str = SCOPE_EXTERNAL
    ) -> None:
        """Register *source* with *scope* before it is rendered."""
        if scope not in _SCOPES:
            raise ValueError(
                f"invalid scope: {scope!r} (expected one of {sorted(_SCOPES)})"
            )
        self._scopes[source] = scope

    def record(self, source: str | None, html: str) -> None:
        """Record the final visible links of *html* under *source*.

        The render entry points call this with the exact HTML they
        return, so the record always reconciles with the published
        output. Sources that were not registered default to
        ``SCOPE_EXTERNAL``.
        """
        if source is None:
            source = DEFAULT_SOURCE
        self._scopes.setdefault(source, SCOPE_EXTERNAL)
        self._links.setdefault(source, []).extend(extract_links(html))

    def sources(self) -> list[str]:
        """Return the names of all sources recorded so far."""
        return list(self._links)

    def links(self, source: str) -> list[str]:
        """Return the final visible links recorded for *source*."""
        return list(self._links.get(source, []))

    def external_summary(self) -> dict[str, int]:
        """Return ``{address: count}`` over all external sources.

        Only ``SCOPE_EXTERNAL`` sources contribute; addresses that occur
        solely in ``SCOPE_INTERNAL`` sources are restricted and never
        appear here.
        """
        counts: Counter[str] = Counter()
        for source, links in self._links.items():
            if self._scopes[source] == SCOPE_EXTERNAL:
                counts.update(links)
        return dict(counts)
