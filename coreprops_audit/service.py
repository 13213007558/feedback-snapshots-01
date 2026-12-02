"""A minimal file service that renders review copies from registered Word
templates, keeping core-properties provenance and delivery status as
independently auditable records.

Design rules enforced here:

1. The registered template file is never opened for writing and never saved
   back; every render (preview or formal) starts from a fresh ``Document``
   loaded from the registered bytes.
2. A preview render is discarded in memory. Nothing from a preview (in
   particular python-docx's default-constructed core properties) can flow
   into a later formal render, because the formal render re-reads the
   template from disk.
3. Every core property emitted into a delivery is set explicitly and its
   source recorded: ``template``, ``publish-params``, ``service-clock`` or
   ``service-explicit-empty``. python-docx library defaults
   (``"Word Document"``, ``"python-docx"``, ``revision=1``,
   ``modified=now()``) are never allowed to leak in silently.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import zipfile
from pathlib import Path

import docx

CORE_PART_NAME = "docProps/core.xml"

TEXT_FIELDS = (
    "title",
    "subject",
    "author",
    "keywords",
    "category",
    "comments",
    "language",
    "identifier",
    "content_status",
    "version",
    "last_modified_by",
)
DATE_FIELDS = ("created", "modified")

# Values python-docx stamps into a default-constructed CorePropertiesPart
# (docx/opc/parts/coreprops.py CorePropertiesPart.default). Used only to
# prove, in verification, that none of them leaked into a delivery.
LIBRARY_DEFAULTS = {"title": "Word Document", "last_modified_by": "python-docx", "revision": 1}


def sha256_of(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def package_has_core_part(path: Path) -> bool:
    """Read-only OPC check: does the package physically contain the part?"""
    with zipfile.ZipFile(path) as package:
        return CORE_PART_NAME in package.namelist()


def snapshot_template_props(path: Path) -> dict:
    """Return the template's real core property values, or {} when the
    template has no core-properties part (library defaults are NOT values)."""
    if not package_has_core_part(path):
        return {}
    core = docx.Document(str(path)).core_properties
    snapshot = {}
    for field_name in TEXT_FIELDS:
        value = getattr(core, field_name)
        if value:
            snapshot[field_name] = value
    for field_name in DATE_FIELDS:
        value = getattr(core, field_name)
        if value is not None:
            snapshot[field_name] = value.isoformat()
    snapshot["revision"] = core.revision
    return snapshot


class FileService:
    def __init__(self, root: Path, clock=None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self.registry_path = self.root / "registry.json"
        self.registry = {"templates": {}, "deliveries": {}}
        if self.registry_path.exists():
            self.registry = json.loads(self.registry_path.read_text())

    # -- template registration -------------------------------------------

    def register_template(self, path: Path, version_id: str) -> dict:
        record = {
            "version_id": version_id,
            "path": str(path),
            "sha256": sha256_of(path),
            "has_core_props_part": package_has_core_part(path),
            "template_props": snapshot_template_props(path),
        }
        self.registry["templates"][version_id] = record
        self._save_registry()
        return record

    # -- rendering --------------------------------------------------------

    def _render(self, version_id: str, params: dict) -> tuple[bytes, dict]:
        """Render a copy from the registered template and return its bytes
        plus a per-field provenance record."""
        template = self.registry["templates"][version_id]
        snapshot = template["template_props"]
        overrides = params.get("core_props", {})
        generated_at = params.get("generated_at") or self.clock()
        if isinstance(generated_at, str):
            generated_at = dt.datetime.fromisoformat(generated_at)
        if generated_at.tzinfo is None:
            generated_at = generated_at.replace(tzinfo=dt.timezone.utc)

        document = docx.Document(template["path"])  # fresh load, read-only use
        core = document.core_properties
        provenance = {}

        for field_name in TEXT_FIELDS:
            if field_name in overrides:
                value, source = overrides[field_name], "publish-params"
                setattr(core, field_name, value)
            elif field_name in snapshot:
                value, source = snapshot[field_name], "template"
            else:
                # Suppress the library default explicitly instead of letting
                # "Word Document" / "python-docx" appear unrecorded.
                value, source = "", "service-explicit-empty"
                setattr(core, field_name, value)
            provenance[field_name] = {"value": value, "source": source}

        if "revision" in overrides:
            value, source = overrides["revision"], "publish-params"
        elif "revision" in snapshot:
            value, source = snapshot["revision"], "template"
        else:
            value, source = 1, "service-explicit-default"
        core.revision = value
        provenance["revision"] = {"value": value, "source": source}

        for field_name in DATE_FIELDS:
            if field_name in overrides:
                value, source = overrides[field_name], "publish-params"
            elif field_name in snapshot:
                value, source = snapshot[field_name], "template"
            else:
                value, source = generated_at.isoformat(), "service-clock"
            setattr(core, field_name, dt.datetime.fromisoformat(value))
            provenance[field_name] = {"value": value, "source": source}

        buffer = io.BytesIO()
        document.save(buffer)
        return buffer.getvalue(), {
            "template_version": version_id,
            "template_sha256": template["sha256"],
            "generated_at": generated_at.isoformat(),
            "fields": provenance,
        }

    # -- deliveries -------------------------------------------------------

    def preview(self, delivery_id: str, version_id: str, params: dict) -> dict:
        """Generate a preview in memory only. The bytes are discarded; the
        template file is untouched."""
        _, provenance = self._render(version_id, params)
        record = {
            "delivery_id": delivery_id,
            "version_id": version_id,
            "params": params,
            "status": "preview_generated",
            "destinations": [],
            "provenance": provenance,
        }
        self.registry["deliveries"][delivery_id] = record
        self._save_registry()
        return record

    def publish(self, delivery_id: str, destinations: list[Path]) -> dict:
        """Persist the formal artifact for a previously previewed delivery.

        Re-renders from the registered template (never reuses preview
        state). Any persist failure marks the delivery ``persist_failed`` so
        it can be retried with the same registered version and params."""
        record = self.registry["deliveries"][delivery_id]
        content, provenance = self._render(record["version_id"], record["params"])
        record["provenance"] = provenance
        record["destinations"] = []
        try:
            for destination in destinations:
                destination = Path(destination)
                with open(destination, "wb") as target:  # fails if dir missing
                    target.write(content)
                record["destinations"].append(str(destination))
        except OSError as error:
            record["status"] = "persist_failed"
            record["error"] = f"{type(error).__name__}: {error}"
            self._save_registry()
            return record
        record.pop("error", None)
        record["status"] = "delivered"
        for destination in record["destinations"]:
            manifest = Path(destination).with_suffix(".provenance.json")
            manifest.write_text(json.dumps(provenance, indent=2, ensure_ascii=False))
        self._save_registry()
        return record

    def retry(self, delivery_id: str, destinations: list[Path]) -> dict:
        """Retry a failed delivery with its recorded version and params."""
        record = self.registry["deliveries"][delivery_id]
        assert record["status"] == "persist_failed", record["status"]
        return self.publish(delivery_id, destinations)

    def _save_registry(self) -> None:
        self.registry_path.write_text(
            json.dumps(self.registry, indent=2, ensure_ascii=False, default=str)
        )
