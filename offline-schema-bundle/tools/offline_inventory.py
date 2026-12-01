"""Offline dependency inventory and replay for a bundle of JSON Schemas.

check-jsonschema resolves ``$ref`` through a ``referencing.Registry``.  A team
that ships schemas offline cannot rely on HTTP(S) retrieval, so it keeps a
catalog that rewrites an external identifier (an ``https://`` ``$id`` /
``$ref``) to a file inside the repository.

This tool mirrors check-jsonschema's retrieval behaviour (same
``referencing`` + ``jsonschema`` stack) but makes the rewrite explicit and
fully offline.  It does two jobs:

* ``inventory`` -- statically walk every reachable document from each root,
  record the document each reference actually resolves to and the identifier
  that is in effect there, flag circular references as legal reuse, and report
  references that cannot be replayed (missing dependencies).
* ``replay`` -- rebuild a registry from the catalog with no network access,
  validate each root against its instances, and print every retrieval so the
  documents used can be compared one-to-one with the inventory.

Only the Python standard library plus ``jsonschema``/``referencing`` are used,
which are the exact libraries check-jsonschema itself depends on.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import pathlib
import sys
import urllib.parse
import urllib.request
from typing import Any

import jsonschema
import referencing
import referencing.exceptions
from referencing.jsonschema import DRAFT202012


@dataclasses.dataclass
class Edge:
    """One reference observed while walking a root schema."""

    source: str
    ref: str
    resolved_base: str
    effective_id: str
    target_path: str | None
    kind: str  # "new" | "reuse" | "cycle" | "missing"
    detail: str = ""


@dataclasses.dataclass
class Route:
    """One way a physical document was reached.

    The same on-disk file can be reached from more than one base: via a
    relative ``file:`` reference and via an external ``https`` identifier that
    the catalog rewrites to it.
    """

    via: str  # "relative-path" | "catalog"
    retrieval_uri: str
    effective_id: str


@dataclasses.dataclass
class Doc:
    """A physical document, keyed by its repository path.

    ``routes`` collects every base/identifier through which this exact file
    was reached, so one document accessed from two bases is still one entry.
    """

    path: pathlib.Path
    sha256: str
    marker: str
    intrinsic_id: str | None
    routes: list[Route] = dataclasses.field(default_factory=list)
    referenced_by: set[str] = dataclasses.field(default_factory=set)


class OfflineError(Exception):
    """Raised when a reference cannot be replayed from local state."""


def sha256_of(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def file_uri(path: pathlib.Path) -> str:
    return path.resolve().as_uri()


def uri_to_path(uri: str) -> pathlib.Path:
    """Inverse of pathlib.Path.as_uri for the file: scheme."""
    parts = urllib.parse.urlsplit(uri)
    return pathlib.Path(urllib.request.url2pathname(parts.netloc + parts.path))


def strip_fragment(uri: str) -> tuple[str, str]:
    return urllib.parse.urldefrag(uri)


def load_json(path: pathlib.Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise OfflineError(f"schema is not a JSON object: {path}")
    return data


class Catalog:
    """Maps external identifiers to repository-local schema files."""

    def __init__(self, bundle_root: pathlib.Path, data: dict[str, Any]) -> None:
        self.bundle_root = bundle_root.resolve()
        self.version = data.get("version", 1)
        self._map: dict[str, pathlib.Path] = {}
        for entry in data.get("mappings", []):
            external = entry["external_id"]
            target = (self.bundle_root / entry["local_path"]).resolve()
            self._map[external] = target

    def lookup(self, external_id: str) -> pathlib.Path | None:
        return self._map.get(external_id)

    def items(self) -> list[tuple[str, pathlib.Path]]:
        return sorted(self._map.items())


def iter_refs(node: Any) -> Any:
    """Yield every $ref / $dynamicRef string anywhere inside a schema node."""
    if isinstance(node, dict):
        for key in ("$ref", "$dynamicRef"):
            value = node.get(key)
            if isinstance(value, str):
                yield value
        for key, value in node.items():
            if key in ("$ref", "$dynamicRef"):
                continue
            yield from iter_refs(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_refs(item)


class OfflineResolver:
    """Catalog-aware, network-free resolver shared by inventory and replay.

    Documents are keyed by their resolved physical path so that one on-disk
    file reached through several bases stays a single document.
    """

    def __init__(self, bundle_root: pathlib.Path, catalog: Catalog) -> None:
        self.bundle_root = bundle_root.resolve()
        self.catalog = catalog
        self.docs: dict[pathlib.Path, Doc] = {}
        self.edges: list[Edge] = []
        self.trace: list[dict[str, str]] = []
        self._contents: dict[pathlib.Path, dict[str, Any]] = {}
        # persistent across roots so cross-root/diamond reuse is detectable.
        # an edge is the (source, ref, resolved target) triple so the same
        # relative ref reached from different bases is retained separately.
        self._visited_nodes: set[pathlib.Path] = set()
        self._seen_edges: set[tuple[pathlib.Path, str, str]] = set()

    # -- retrieval -------------------------------------------------------
    def resolve_target(
        self, base_uri: str, ref: str
    ) -> tuple[str, pathlib.Path | None, str]:
        """Resolve ``ref`` against ``base_uri`` the way referencing does.

        Returns (resolved_uri_without_fragment, local_path_or_None, kind).
        ``kind`` is "missing:..." when the identifier cannot be replayed.
        """
        if ref.startswith("#"):
            full = base_uri
        else:
            full = urllib.parse.urljoin(base_uri, ref)
        resolved, _fragment = strip_fragment(full)
        scheme = urllib.parse.urlsplit(resolved).scheme
        if scheme in ("http", "https"):
            target = self.catalog.lookup(resolved)
            if target is None or not target.exists():
                reason = (
                    "no catalog mapping"
                    if target is None
                    else "catalog target file is absent"
                )
                return resolved, target, f"missing:{reason}"
            return resolved, target, "external"
        if scheme == "file":
            target = uri_to_path(resolved)
            if not target.exists():
                return resolved, target, "missing:local file absent"
            return resolved, target, "file"
        return resolved, None, "missing:unsupported uri scheme"

    def _intrinsic_id(self, path: pathlib.Path) -> tuple[dict[str, Any], str | None]:
        data = load_json(path)
        intrinsic = data.get("$id") if isinstance(data.get("$id"), str) else None
        return data, intrinsic

    @staticmethod
    def effective_base(intrinsic_id: str | None, retrieval_uri: str) -> str:
        """Return the base URI a document's relative refs are resolved against.

        An absolute ``$id`` wins.  A relative ``$id`` (e.g. ``"./node-a.json"``)
        is resolved against the document's own retrieval URI, mirroring how the
        materialized dist anchors it to a ``file:`` URI.  With no ``$id`` the
        retrieval URI itself is the base.
        """
        if not intrinsic_id:
            return retrieval_uri
        if urllib.parse.urlsplit(intrinsic_id).scheme == "":
            return urllib.parse.urljoin(retrieval_uri, intrinsic_id)
        return intrinsic_id

    def _ensure_doc(
        self, path: pathlib.Path, retrieval_uri: str, via: str
    ) -> tuple[Doc, dict[str, Any]]:
        path = path.resolve()
        doc = self.docs.get(path)
        if doc is None:
            data, intrinsic = self._intrinsic_id(path)
            marker = data.get("title", "")
            doc = Doc(
                path=path,
                sha256=sha256_of(path),
                marker=marker,
                intrinsic_id=intrinsic,
            )
            self.docs[path] = doc
            self._contents[path] = data
        data = self._contents[path]
        effective_id = self.effective_base(doc.intrinsic_id, retrieval_uri)
        if not any(route.retrieval_uri == retrieval_uri for route in doc.routes):
            doc.routes.append(
                Route(via=via, retrieval_uri=retrieval_uri, effective_id=effective_id)
            )
        return doc, data

    def retrieve(self, uri: str) -> referencing.Resource:
        """referencing retrieve callable: never opens a socket."""
        resolved, _frag = strip_fragment(uri)
        scheme = urllib.parse.urlsplit(resolved).scheme
        if scheme in ("http", "https"):
            target = self.catalog.lookup(resolved)
            if target is None or not target.exists():
                raise referencing.exceptions.NoSuchResource(ref=resolved)
            path, retrieval_uri, via = target, resolved, "catalog"
        elif scheme == "file":
            path = uri_to_path(resolved)
            if not path.exists():
                raise referencing.exceptions.Unretrievable(ref=resolved)
            retrieval_uri, via = resolved, "relative-path"
        else:
            raise referencing.exceptions.NoSuchResource(ref=resolved)
        doc, data = self._ensure_doc(path, retrieval_uri, via)
        self.trace.append(
            {
                "retrieval_uri": retrieval_uri,
                "effective_id": self.effective_base(doc.intrinsic_id, retrieval_uri),
                "local_path": str(doc.path.relative_to(self.bundle_root)),
                "marker": doc.marker,
                "sha256": doc.sha256,
            }
        )
        return self._resource_for(path, retrieval_uri, data)

    # -- static walk -----------------------------------------------------
    def walk_root(self, root_path: pathlib.Path) -> None:
        root_path = root_path.resolve()
        root_uri = file_uri(root_path)
        root_doc, _ = self._ensure_doc(root_path, root_uri, "relative-path")
        on_stack: set[pathlib.Path] = set()

        def rel(path: pathlib.Path) -> str:
            return str(path.resolve().relative_to(self.bundle_root))

        def visit(current: pathlib.Path, base_uri: str) -> None:
            data = self._contents[current]
            on_stack.add(current)
            for ref in iter_refs(data):
                resolved, target, kind = self.resolve_target(base_uri, ref)
                edge_key = (current, ref, resolved)
                if edge_key in self._seen_edges:
                    continue
                self._seen_edges.add(edge_key)
                if kind.startswith("missing"):
                    self.edges.append(
                        Edge(
                            source=rel(current),
                            ref=ref,
                            resolved_base=resolved,
                            effective_id=resolved,
                            target_path=str(target.relative_to(self.bundle_root))
                            if target is not None
                            else None,
                            kind="missing",
                            detail=kind,
                        )
                    )
                    continue
                assert target is not None
                target = target.resolve()
                doc, _ = self._ensure_doc(
                    target,
                    resolved,
                    "catalog" if kind == "external" else "relative-path",
                )
                doc.referenced_by.add(rel(current))
                if target in on_stack:
                    edge_kind = "cycle"
                    detail = "circular reference (legal: target is active on stack)"
                elif target in self._visited_nodes:
                    edge_kind = "reuse"
                    detail = "shared document already loaded (diamond/cross-root)"
                else:
                    edge_kind, detail = "new", ""
                target_effective = self.effective_base(doc.intrinsic_id, resolved)
                self.edges.append(
                    Edge(
                        source=rel(current),
                        ref=ref,
                        resolved_base=resolved,
                        effective_id=target_effective,
                        target_path=rel(target),
                        kind=edge_kind,
                        detail=detail,
                    )
                )
                if edge_kind == "new":
                    visit(target, target_effective)
            on_stack.discard(current)
            self._visited_nodes.add(current)

        visit(root_path, self.effective_base(root_doc.intrinsic_id, root_uri))

    # -- live replay -----------------------------------------------------
    def _resource_for(
        self, path: pathlib.Path, retrieval_uri: str, data: dict[str, Any]
    ) -> referencing.Resource:
        # normalize a relative $id to this document's absolute file URI so the
        # referencing resolver keeps a correct, relocatable base for its refs
        normalized = dict(data)
        intrinsic = normalized.get("$id")
        if isinstance(intrinsic, str) and urllib.parse.urlsplit(intrinsic).scheme == "":
            normalized["$id"] = self.effective_base(intrinsic, retrieval_uri)
        return referencing.Resource.from_contents(
            normalized, default_specification=DRAFT202012
        )

    def build_validator(self, root_path: pathlib.Path) -> jsonschema.protocols.Validator:
        root_path = root_path.resolve()
        root_uri = file_uri(root_path)
        root_data = load_json(root_path)
        root_resource = self._resource_for(root_path, root_uri, root_data)
        registry = referencing.Registry(retrieve=self.retrieve).with_resource(
            uri=root_uri, resource=root_resource
        )
        validator_cls = jsonschema.validators.validator_for(root_data)
        validator = validator_cls(root_data, registry=registry)
        # anchor the resolver at the root's retrieval URI so id-less relative
        # refs resolve against the root's location, exactly like a local file
        return validator.evolve(_resolver=registry.resolver(base_uri=root_uri))


def relative_to_bundle(bundle_root: pathlib.Path, path: pathlib.Path) -> str:
    try:
        return str(path.resolve().relative_to(bundle_root.resolve()))
    except ValueError:
        return str(path)


def build_manifest(
    bundle_root: pathlib.Path,
    catalog: Catalog,
    roots: list[pathlib.Path],
    resolver: OfflineResolver,
) -> dict[str, Any]:
    documents = []
    for _path, doc in sorted(resolver.docs.items(), key=lambda item: str(item[0])):
        rel = relative_to_bundle(bundle_root, doc.path)
        documents.append(
            {
                "local_path": rel,
                "intrinsic_id": doc.intrinsic_id,
                "effective_ids": sorted({route.effective_id for route in doc.routes}),
                "sha256": doc.sha256,
                "marker": doc.marker,
                "routes": [dataclasses.asdict(route) for route in doc.routes],
                "referenced_by": sorted(doc.referenced_by),
            }
        )

    references = [dataclasses.asdict(edge) for edge in resolver.edges]
    missing = [edge for edge in references if edge["kind"] == "missing"]
    cycles = [edge for edge in references if edge["kind"] == "cycle"]
    return {
        "schema_version": 1,
        "bundle_root": str(bundle_root.resolve()),
        "catalog_version": catalog.version,
        "catalog_mappings": [
            {
                "external_id": external_id,
                "local_path": relative_to_bundle(bundle_root, target),
                "exists": target.exists(),
            }
            for external_id, target in catalog.items()
        ],
        "roots": [relative_to_bundle(bundle_root, root) for root in roots],
        "summary": {
            "documents": len(documents),
            "references": len(references),
            "new_documents": sum(1 for e in references if e["kind"] == "new"),
            "reused_documents": sum(1 for e in references if e["kind"] == "reuse"),
            "circular_reuses": len(cycles),
            "missing_dependencies": len(missing),
        },
        "documents": documents,
        "references": references,
        "missing_dependencies": missing,
        "circular_references": cycles,
        "replay_hint": (
            "Replay with: python tools/offline_inventory.py replay "
            "--catalog catalog/catalog.json --root <schema> --instance <data>"
        ),
    }


def render_report(manifest: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("OFFLINE SCHEMA DEPENDENCY INVENTORY")
    lines.append("=" * 60)
    lines.append(f"bundle root : {manifest['bundle_root']}")
    lines.append(f"catalog     : v{manifest['catalog_version']}")
    lines.append("")
    lines.append("Catalog rewrites (external identifier -> repository file)")
    lines.append("-" * 60)
    for mapping in manifest["catalog_mappings"]:
        status = "OK" if mapping["exists"] else "BROKEN"
        lines.append(
            f"  [{status}] {mapping['external_id']}"
        )
        lines.append(f"        -> {mapping['local_path']}")
    lines.append("")
    lines.append("Documents actually required (one entry per physical file)")
    lines.append("-" * 60)
    for doc in manifest["documents"]:
        lines.append(f"  {doc['local_path']}")
        base_note = doc["intrinsic_id"] or "(none; retrieval URI is base)"
        lines.append(f"      intrinsic $id : {base_note}")
        lines.append(f"      marker         : {doc['marker']}")
        lines.append(f"      sha256         : {doc['sha256'][:16]}...")
        for effective_id in doc["effective_ids"]:
            lines.append(f"      effective id   : {effective_id}")
        for route in doc["routes"]:
            lines.append(
                f"      route [{route['via']:13}] {route['retrieval_uri']}"
            )
        if doc["referenced_by"]:
            lines.append(f"      referenced by  : {', '.join(doc['referenced_by'])}")
    lines.append("")
    lines.append("References")
    lines.append("-" * 60)
    for edge in manifest["references"]:
        tag = edge["kind"].upper()
        lines.append(f"  [{tag}] {edge['source']}")
        lines.append(f"        $ref {edge['ref']}")
        lines.append(f"        -> {edge['target_path'] or edge['resolved_base']}")
        if edge["detail"]:
            lines.append(f"        note: {edge['detail']}")
    lines.append("")
    lines.append("Circular references (legal reuse vs missing dependency)")
    lines.append("-" * 60)
    if manifest["circular_references"]:
        for edge in manifest["circular_references"]:
            lines.append(
                f"  LEGAL CYCLE  {edge['source']} $ref {edge['ref']} "
                f"reuses already-loaded {edge['target_path']}"
            )
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Missing / non-replayable dependencies")
    lines.append("-" * 60)
    if manifest["missing_dependencies"]:
        for edge in manifest["missing_dependencies"]:
            lines.append(f"  MISSING  {edge['source']}")
            lines.append(f"        $ref {edge['ref']}")
            lines.append(f"        resolved id: {edge['resolved_base']}")
            lines.append(f"        reason     : {edge['detail']}")
            if edge["target_path"]:
                lines.append(f"        expected at: {edge['target_path']}")
    else:
        lines.append("  (none)")
    lines.append("")
    summary = manifest["summary"]
    lines.append("Summary")
    lines.append("-" * 60)
    for key, value in summary.items():
        lines.append(f"  {key:22}: {value}")
    return "\n".join(lines)


def cmd_inventory(args: argparse.Namespace) -> int:
    bundle_root = pathlib.Path(args.bundle_root).resolve()
    catalog_path = pathlib.Path(args.catalog).resolve()
    catalog = Catalog(bundle_root, json.loads(catalog_path.read_text(encoding="utf-8")))
    resolver = OfflineResolver(bundle_root, catalog)
    roots = [pathlib.Path(root).resolve() for root in args.root]
    for root in roots:
        resolver.walk_root(root)
    manifest = build_manifest(bundle_root, catalog, roots, resolver)
    manifest_path = pathlib.Path(args.manifest).resolve()
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(render_report(manifest))
    print(f"\nmanifest written: {manifest_path}")
    if args.strict and manifest["summary"]["missing_dependencies"]:
        return 1
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    bundle_root = pathlib.Path(args.bundle_root).resolve()
    catalog = Catalog(
        bundle_root,
        json.loads(pathlib.Path(args.catalog).resolve().read_text(encoding="utf-8")),
    )
    resolver = OfflineResolver(bundle_root, catalog)
    root_path = pathlib.Path(args.root).resolve()
    validator = resolver.build_validator(root_path)
    # static walk first so a failed retrieval can be attributed to its source $ref
    resolver.walk_root(root_path)
    instance_path = pathlib.Path(args.instance).resolve()
    instance = json.loads(instance_path.read_text(encoding="utf-8"))

    print("OFFLINE REPLAY (network disabled; catalog rewrite only)")
    print("=" * 60)
    print(f"root     : {relative_to_bundle(bundle_root, root_path)}")
    print(f"instance : {relative_to_bundle(bundle_root, instance_path)}")
    print("")
    exit_code = 0
    try:
        errors = list(validator.iter_errors(instance))
    except referencing.exceptions.Unresolvable as exc:
        failed_uri = getattr(exc, "ref", None) or str(exc).split(":", 1)[-1].strip()
        print("RESULT   : REFERENCE COULD NOT BE REPLAYED")
        print(f"error    : {exc}")
        # explain why this identifier cannot be replayed, and which edge owns it
        target = resolver.catalog.lookup(failed_uri)
        if target is None:
            reason = "no catalog mapping for this external identifier"
        elif not target.exists():
            reason = (
                "catalog maps it to "
                f"{relative_to_bundle(bundle_root, target)} but that file is absent"
            )
        else:
            reason = "identifier could not be resolved offline"
        print(f"reason   : {reason}")
        owners = [
            edge for edge in resolver.edges
            if edge.resolved_base == failed_uri and edge.kind == "missing"
        ]
        for edge in owners:
            print(f"source   : {edge.source}  $ref {edge.ref}")
        print("")
        print("Retrievals attempted before failure:")
        for item in resolver.trace:
            print(f"  - {item['retrieval_uri']}")
            print(f"      file {item['local_path']} ({item['marker']})")
        return 2

    print("Documents retrieved during validation (in order)")
    print("-" * 60)
    seen: set[str] = set()
    for item in resolver.trace:
        reused = item["retrieval_uri"] in seen
        seen.add(item["retrieval_uri"])
        suffix = "  [reused, no re-fetch]" if reused else ""
        print(f"  - {item['retrieval_uri']}{suffix}")
        print(f"      file {item['local_path']}")
        print(f"      id   {item['effective_id']}")
        print(f"      mark {item['marker']}  sha {item['sha256'][:12]}")
    print("")
    if errors:
        exit_code = 1
        print("RESULT   : INVALID")
        for err in errors:
            pointer = "/" + "/".join(str(part) for part in err.absolute_path)
            print(f"  {pointer or '$'}: {err.message}")
    else:
        print("RESULT   : VALID")
    return exit_code


def cmd_materialize(args: argparse.Namespace) -> int:
    """Copy the bundle into a self-contained offline directory.

    Relative ``$id`` values are rewritten to the absolute ``file:`` URI of
    their own document so an unmodified check-jsonschema CLI can resolve the
    whole reference graph offline with no extra flags.  Absolute ``$id``
    values (e.g. stable external https identifiers) are left untouched.
    """
    src_root = pathlib.Path(args.bundle_root).resolve()
    out_root = pathlib.Path(args.output).resolve()
    schema_files = sorted(src_root.glob("schemas/**/*.json"))
    rewritten: list[str] = []
    for src in schema_files:
        dest = out_root / src.relative_to(src_root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = load_json(src)
        intrinsic = data.get("$id")
        if isinstance(intrinsic, str):
            scheme = urllib.parse.urlsplit(intrinsic).scheme
            if scheme == "":  # relative $id: anchor it to this dist file's URI
                data["$id"] = dest.resolve().as_uri()
                rewritten.append(str(src.relative_to(src_root)))
        rendered = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        dest.write_text(rendered, encoding="utf-8")
    # copy instances and catalog verbatim so the dist is a complete replay bundle
    for folder in ("instances", "catalog"):
        for src in (src_root / folder).glob("**/*"):
            if src.is_file():
                dest = out_root / src.relative_to(src_root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(src.read_bytes())
    print(f"materialized {len(schema_files)} schemas -> {out_root}")
    for rel in rewritten:
        print(f"  normalized relative $id in {rel}")
    print("validate with: check-jsonschema --schemafile "
          "schemas/roots/root-relative.json instances/valid.json")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bundle-root",
        default=".",
        help="repository root that catalog local_path values are relative to",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inv = sub.add_parser("inventory", help="walk roots and emit an offline manifest")
    inv.add_argument("--catalog", required=True)
    inv.add_argument("--root", action="append", required=True)
    inv.add_argument("--manifest", required=True)
    inv.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 if any reference cannot be replayed",
    )
    inv.set_defaults(func=cmd_inventory)

    rep = sub.add_parser("replay", help="validate offline using only the catalog")
    rep.add_argument("--catalog", required=True)
    rep.add_argument("--root", required=True)
    rep.add_argument("--instance", required=True)
    rep.set_defaults(func=cmd_replay)

    mat = sub.add_parser(
        "materialize",
        help="emit a self-contained dist with absolute file $ids for the stock CLI",
    )
    mat.add_argument("--output", required=True)
    mat.set_defaults(func=cmd_materialize)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
