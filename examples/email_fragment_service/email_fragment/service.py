"""Email fragment service: Mako lookup wiring and scenario operations.

The service owns one shared :class:`RecordingMemoryStore`, one
:class:`~mako.lookup.TemplateLookup` over a *runtime copy* of the canonical
templates, and the provider-version/catalog indexes.  Business operations
(rule update, late write-back) live here and in :mod:`email_fragment.rules`;
the deterministic end-to-end choreography lives in
:mod:`email_fragment.scenario`.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mako.lookup import TemplateLookup

from email_fragment.backend import RecordingMemoryStore
from email_fragment.keys import (
    PURPOSE_INTERNAL,
    PURPOSE_PUBLIC,
    FragmentCatalog,
    ProviderVersionIndex,
)

PLUGIN_NAME = "email-fragment-recording"
PACKAGE_DIR = Path(__file__).resolve().parent.parent
CANONICAL_TEMPLATE_DIR = PACKAGE_DIR / "templates"

SITE_TEMPLATE = {
    "public": "public_email.mako",
    "internal": "internal_email.mako",
}
SITE_PURPOSE = {
    "public": PURPOSE_PUBLIC,
    "internal": PURPOSE_INTERNAL,
}

# Cache-rule stamps declared inside each child template.  The rule-update
# scenario rewrites the public child's stamp only.
SITE_RULE_SPEC = {
    "public": {
        "uri": "public_email.mako",
        "fragment": "direct_banner",
        "const": "PUBLIC_DIRECT_CACHE_RULE",
        "old_value": "public-direct-rule-v1",
        "new_value": "public-direct-rule-v2",
    },
    "internal": {
        "uri": "internal_email.mako",
        "fragment": "direct_banner",
        "const": "INTERNAL_DIRECT_CACHE_RULE",
        "value": "internal-direct-rule-v1",
    },
}
SHARED_PARENT_URI = "email_base.mako"
SHARED_FRAGMENT = "shared_footer"


@dataclass
class RenderResult:
    site: str
    step: str
    html: str
    purpose: str
    template_uri: str


@dataclass
class ChildRuleUpdate:
    site: str
    selector: tuple[str, str, str]
    uri: str
    fragment: str
    const: str
    old_rule: str
    new_rule: str
    path: str
    old_key: str
    old_value: str
    fence_epoch_before: int


@dataclass
class LateProducerTicket:
    producer_id: str
    site: str
    selector: tuple[str, str, str]
    old_key: str
    old_value: str
    fence_epoch: int
    captured_step: str
    rule_label: str


class EmailFragmentService:
    """Wires Mako templates to the purpose/version recording backend."""

    def __init__(
        self,
        source_dir: str | os.PathLike[str] | None = None,
        workdir: str | os.PathLike[str] | None = None,
    ) -> None:
        self.source_dir = Path(source_dir) if source_dir else CANONICAL_TEMPLATE_DIR
        if workdir is None:
            workdir = Path(
                tempfile.mkdtemp(prefix="email-fragment-service-", dir=os.environ.get("TMPDIR"))
            )
        self.workdir = Path(workdir)
        self.runtime_templates = self.workdir / "templates"
        self.runtime_templates.mkdir(parents=True, exist_ok=True)

        self.store = RecordingMemoryStore()
        self._copy_templates()

        self.version_index = ProviderVersionIndex(self.runtime_templates)
        self.catalog = FragmentCatalog(self.runtime_templates)
        self.store.catalog = self.catalog

        self.lookup = self._build_lookup()
        self.render_results: list[RenderResult] = []

    # -- setup ---------------------------------------------------------

    def _copy_templates(self) -> None:
        for path in self.source_dir.glob("*.mako"):
            shutil.copyfile(path, self.runtime_templates / path.name)

    def _build_lookup(self) -> TemplateLookup:
        return TemplateLookup(
            directories=[str(self.runtime_templates)],
            cache_impl=PLUGIN_NAME,
            cache_args={"recording_store": self.store},
            filesystem_checks=True,
        )

    def force_template_reload(self, uri: str) -> None:
        """Drop a cached Template so the next get_template reloads source."""

        self.lookup._collection.pop(uri, None)
        self.lookup._uri_cache.pop(uri, None)

    # -- rendering -----------------------------------------------------

    def render_site(self, site: str, subject: str, step: str) -> RenderResult:
        purpose = SITE_PURPOSE[site]
        uri = SITE_TEMPLATE[site]
        with self.store.step_scope(step, purpose):
            template = self.lookup.get_template(uri)
            html = template.render(
                email_subject=subject,
                mail_purpose=purpose,
                _email_fragment_version_index=self.version_index,
            )
        result = RenderResult(
            site=site, step=step, html=html, purpose=purpose, template_uri=uri
        )
        self.render_results.append(result)
        return result

    # -- rule update ---------------------------------------------------

    def prepare_child_rule_update(self, site: str) -> ChildRuleUpdate:
        """Rewrite *only* the runtime child template's cache-rule stamp.

        Captures the live (old-revision) direct-fragment entry so the old
        producer can later write its stale payload back.
        """

        spec = SITE_RULE_SPEC[site]
        purpose = SITE_PURPOSE[site]
        selector = (purpose, spec["fragment"], spec["uri"])

        live = [
            entry
            for entry in self.store.entries.values()
            if (entry.purpose, entry.fragment, entry.provider) == selector
        ]
        if len(live) != 1:
            raise RuntimeError(
                "expected exactly one live entry for %s, found %d"
                % (selector, len(live))
            )
        old_entry = live[0]
        fence_epoch_before = self.store.fences.get(selector, 0)

        path = self.runtime_templates / spec["uri"]
        text = path.read_text(encoding="utf-8")
        old_decl = f'{spec["const"]} = "{spec["old_value"]}"'
        new_decl = f'{spec["const"]} = "{spec["new_value"]}"'
        if old_decl not in text:
            raise RuntimeError(
                "rule stamp %r not found in %s" % (old_decl, path)
            )
        path.write_text(text.replace(old_decl, new_decl), encoding="utf-8")
        # write_text refreshes the mtime; additionally drop the cached Template
        # so the next get_template deterministically recompiles the child.
        self.catalog.rescan()
        self.force_template_reload(spec["uri"])

        return ChildRuleUpdate(
            site=site,
            selector=selector,
            uri=spec["uri"],
            fragment=spec["fragment"],
            const=spec["const"],
            old_rule=spec["old_value"],
            new_rule=spec["new_value"],
            path=str(path),
            old_key=old_entry.key,
            old_value=old_entry.value,
            fence_epoch_before=fence_epoch_before,
        )

    def invalidate_child_rule_fragment(
        self, update: ChildRuleUpdate, reason: str, location: str
    ) -> dict[str, Any]:
        return self.store.invalidate_selector(
            purpose=update.selector[0],
            fragment=update.fragment,
            provider=update.uri,
            reason=reason,
            location=location,
        )

    def build_old_producer_ticket(
        self, update: ChildRuleUpdate, captured_step: str
    ) -> LateProducerTicket:
        return LateProducerTicket(
            producer_id=f"old-producer:{update.site}:{update.fragment}@{update.old_rule}",
            site=update.site,
            selector=update.selector,
            old_key=update.old_key,
            old_value=update.old_value,
            fence_epoch=update.fence_epoch_before,
            captured_step=captured_step,
            rule_label=f"{update.const}={update.old_rule}",
        )

    def late_producer_writeback(
        self, ticket: LateProducerTicket, location: str
    ) -> dict[str, Any]:
        return self.store.write_back(
            key=ticket.old_key,
            value=ticket.old_value,
            selector=ticket.selector,
            fence_epoch=ticket.fence_epoch,
            producer=ticket.producer_id,
            location=location,
        )

    # -- reporting -----------------------------------------------------

    def ledger(self) -> dict[str, Any]:
        return self.store.ledger()
