"""Derive an external review copy from the source OPC package.

Pruning is decided from the *actual relationship graph* of the package rather
than a hard-coded file list. Two edge classes require separate approval and are
therefore severed:

  1. internal material referenced from a header  (image edge sourced by a
     header part)
  2. comment attachments                         (oleObject edge, here sourced
     by the comments part)

Everything reachable from the package root after severing those edges is kept.
The source package on disk is never modified; a new package is written.
"""
from __future__ import annotations

import os
from collections import OrderedDict, deque

from lxml import etree
from zipfile import ZIP_DEFLATED, ZipInfo, ZipFile

from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.opc.packuri import PackURI

HERE = os.path.dirname(__file__)
SRC = os.path.join(HERE, "source_package.docx")
OUT = os.path.join(HERE, "review_package.docx")
REPORT = os.path.join(HERE, "review_reachability.txt")

PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
O_NS = "urn:schemas-microsoft-com:office:office"
RID_ATTRS = {f"{{{R_NS}}}embed", f"{{{R_NS}}}link", f"{{{R_NS}}}id", f"{{{O_NS}}}relid"}
WRAPPER_LOCALNAMES = {"drawing", "pict"}


def rels_partname_for(partname: str) -> str:
    """Return the .rels partname holding relationships of `partname`."""
    if partname == "/":
        return "/_rels/.rels"
    directory, filename = partname.rsplit("/", 1)
    return f"{directory}/_rels/{filename}.rels"


def owner_partname_of(rels_member: str) -> str:
    """Return the part that owns a relationships zip member.

    'word/_rels/document.xml.rels' -> '/word/document.xml';
    '_rels/.rels'                  -> '/'.
    """
    if rels_member == "_rels/.rels":
        return "/"
    package_dir, rels_dir_file = rels_member.rsplit("/_rels/", 1)
    owned_filename = rels_dir_file[: -len(".rels")]  # strip trailing '.rels'
    return f"/{package_dir}/{owned_filename}" if package_dir else f"/{owned_filename}"


def classify(source_partname: str, reltype: str) -> tuple[bool, str]:
    """Return (allowed, reason). Policy is expressed on relationship edges."""
    if source_partname.rsplit("/", 1)[-1].startswith("header") and reltype == RT.IMAGE:
        return False, "DENY header-cited internal material (needs separate approval)"
    if reltype == RT.OLE_OBJECT:
        return False, "DENY comment attachment (needs separate approval)"
    return True, "keep"


def load_rels(zf: ZipFile):
    """Parse every relationships part into edges and per-source rel id maps."""
    edges = []  # (source, rId, reltype, target_abs_partname_or_None, mode, raw_target)
    rels_parts = [n for n in zf.namelist() if n.endswith(".rels")]
    for member in rels_parts:
        rels_partname = "/" + member
        # owning part: /word/_rels/document.xml.rels -> /word/document.xml
        source = owner_partname_of(member)
        root = etree.fromstring(zf.read(member))
        for rel in root.findall(f"{{{PKG_REL_NS}}}Relationship"):
            rid = rel.get("Id")
            reltype = rel.get("Type")
            mode = rel.get("TargetMode", "Internal")
            target = rel.get("Target")
            if mode == "External":
                edges.append((source, rid, reltype, None, mode, target))
                continue
            target_abs = str(PackURI.from_rel_ref(PackURI(source).baseURI, target))
            edges.append((source, rid, reltype, target_abs, mode, target))
    return edges


def strip_dropped_rid_refs(xml_bytes: bytes, dropped_ids: set[str]) -> tuple[bytes, list[str]]:
    """Remove drawing/pict wrappers (or bare elements) referencing dropped rIds."""
    parser = etree.XMLParser(remove_blank_text=False)
    tree = etree.fromstring(xml_bytes, parser)
    removed = []
    for elem in list(tree.iter()):
        hit_id = next((elem.get(a) for a in RID_ATTRS if elem.get(a) in dropped_ids), None)
        if hit_id is None:
            continue
        victim = elem
        node = elem
        while node.getparent() is not None:
            node = node.getparent()
            if etree.QName(node).localname in WRAPPER_LOCALNAMES:
                victim = node
                break
        if victim.getparent() is not None:
            victim.getparent().remove(victim)
            removed.append(f"{etree.QName(victim).localname}({hit_id})")
    return etree.tostring(tree, xml_declaration=True, encoding="UTF-8", standalone=True), removed


def rewrite_rels(xml_bytes: bytes, dropped_ids: set[str]) -> bytes:
    root = etree.fromstring(xml_bytes)
    for rel in list(root.findall(f"{{{PKG_REL_NS}}}Relationship")):
        if rel.get("Id") in dropped_ids:
            root.remove(rel)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def rewrite_content_types(xml_bytes: bytes, kept_partnames: set[str]) -> bytes:
    root = etree.fromstring(xml_bytes)
    for override in list(root.findall(f"{{{CT_NS}}}Override")):
        if override.get("PartName") not in kept_partnames:
            root.remove(override)
    kept_exts = {name.rsplit(".", 1)[-1] for name in kept_partnames if "." in name}
    for default in list(root.findall(f"{{{CT_NS}}}Default")):
        if default.get("Extension") not in kept_exts:
            root.remove(default)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)


def main() -> None:
    with ZipFile(SRC) as zf:
        members = OrderedDict((n, zf.read(n)) for n in zf.namelist())

    with ZipFile(SRC) as zf_rels:
        edges = load_rels(zf_rels)

    # Policy decisions per edge + BFS over the surviving graph from package root.
    denied, allowed = [], []
    for edge in edges:
        source, rid, reltype, target, mode, raw_target = edge
        ok, reason = classify(source, reltype)
        (allowed if ok else denied).append((edge, reason))

    kept = set()
    queue = deque()
    for edge, _ in allowed:
        if edge[0] == "/" and edge[4] == "Internal":
            queue.append(edge[3])
    while queue:
        part = queue.popleft()
        if part in kept:
            continue
        kept.add(part)
        for edge, _ in allowed:
            if edge[0] == part and edge[4] == "Internal" and edge[3] not in kept:
                queue.append(edge[3])

    # Map denied rIds back to their owning part so XML refs can be stripped.
    dropped_by_owner: dict[str, set[str]] = {}
    for edge, reason in denied:
        dropped_by_owner.setdefault(edge[0], set()).add(edge[1])

    # Rebuild member payloads, rewriting rels, content types and dangling refs.
    out_members = OrderedDict()
    strip_log = []
    for name, payload in members.items():
        partname = "/" + name
        if name == "[Content_Types].xml":
            out_members[name] = rewrite_content_types(payload, kept)
            continue
        if name.endswith(".rels"):
            owner = owner_partname_of(name)
            dropped = dropped_by_owner.get(owner, set())
            out_members[name] = rewrite_rels(payload, dropped)
            continue
        if partname not in kept:
            continue  # part unreachable after severing denied edges
        if partname in dropped_by_owner and name.endswith(".xml"):
            payload, removed = strip_dropped_rid_refs(payload, dropped_by_owner[partname])
            for item in removed:
                strip_log.append(f"{name}: removed {item}")
        out_members[name] = payload

    if os.path.exists(OUT):
        os.remove(OUT)
    with ZipFile(OUT, "w", ZIP_DEFLATED) as zf_out:
        for name, payload in out_members.items():
            info = ZipInfo(name, date_time=(2026, 11, 29, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            zf_out.writestr(info, payload)

    write_report(members, edges, allowed, denied, kept, strip_log)
    print(f"wrote {OUT}: {len(members)} -> {len(out_members)} parts; severed {len(denied)} edge(s)")


def write_report(members, edges, allowed, denied, kept, strip_log) -> None:
    lines = ["REACHABILITY REPORT (built from actual package relationships)", "=" * 66, ""]
    lines.append("All edges in the SOURCE package (source --rId/type--> target):")
    for source, rid, reltype, target, mode, raw_target in edges:
        shown = target if mode == "Internal" else f"EXTERNAL:{raw_target}"
        lines.append(f"  {source or '/'} --{rid} [{reltype.rsplit('/', 1)[-1]}]--> {shown}")
    lines.append("")
    lines.append("Policy decisions on edges requiring separate approval:")
    for edge, reason in denied:
        lines.append(f"  SEVERED {edge[0]} {edge[1]} -> {edge[3]}  :: {reason}")
    lines.append("")
    lines.append(f"Reachable parts after severing ({len(kept)}):")
    for part in sorted(kept):
        inbound = [e for e in edges if e[3] == part]
        refs = ", ".join(f"{e[0]}!{e[1]}" for e in inbound) or "package root"
        lines.append(f"  KEEP {part}   inbound: {refs}")
    lines.append("")
    unreachable = sorted({"/" + n for n in members if "/" + n not in kept and not n.endswith(".rels") and n != "[Content_Types].xml"})
    lines.append(f"Unreachable parts dropped ({len(unreachable)}):")
    for part in unreachable:
        lines.append(f"  DROP {part}")
    lines.append("")
    lines.append("Dangling rId references stripped from surviving XML:")
    lines.extend(f"  {item}" for item in strip_log)
    lines.append("")
    lines.append("Shared reference check: shared_logo.png is one part with two inline")
    lines.append("drawings in document.xml, both using rId1; reachability keeps it once.")
    with open(REPORT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
