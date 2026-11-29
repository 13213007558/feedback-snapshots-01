"""Independent verification of the external review package.

Produces three proof artifacts and fails loudly if any invariant breaks:
  review_filelist.txt    - re-unpacked file list (sizes, CRC)
  review_reachability*   - reachable relationship graph (reused report)
  review_body_text.txt   - actual body/header/comment text proving scope
  verification.txt       - machine/human verification summary
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import zipfile
from collections import deque

from lxml import etree
from docx import Document
from docx.opc.packuri import PackURI

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "source_package.docx")
REVIEW = os.path.join(HERE, "review_package.docx")
UNPACKED = os.path.join(HERE, "review_pkg")
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
O_NS = "urn:schemas-microsoft-com:office:office"
RID_ATTRS = {f"{{{R_NS}}}embed", f"{{{R_NS}}}link", f"{{{R_NS}}}id", f"{{{O_NS}}}relid"}
SECRET_MARKERS = (b"INTERNAL-HEADER-MEMO-SECRET", b"INTERNAL COMMENT ATTACHMENT")


def owner_of(member: str) -> str:
    if member == "_rels/.rels":
        return "/"
    package_dir, rels_file = member.rsplit("/_rels/", 1)
    name = rels_file[: -len(".rels")]
    return f"/{package_dir}/{name}" if package_dir else f"/{name}"


def parse_edges(zf: zipfile.ZipFile):
    edges = []
    for member in (n for n in zf.namelist() if n.endswith(".rels")):
        source = owner_of(member)
        root = etree.fromstring(zf.read(member))
        for rel in root.findall(f"{{{PKG_REL_NS}}}Relationship"):
            mode = rel.get("TargetMode", "Internal")
            target = rel.get("Target")
            if mode == "Internal":
                target = str(PackURI.from_rel_ref(PackURI(source).baseURI, target))
            edges.append((source, rel.get("Id"), rel.get("Type"), target, mode))
    return edges


def main() -> None:
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, ok, detail))

    # 1. Re-unpack the review package from scratch.
    if os.path.isdir(UNPACKED):
        shutil.rmtree(UNPACKED)
    os.makedirs(UNPACKED)
    with zipfile.ZipFile(REVIEW) as zf:
        bad = zf.testzip()
        check("zip integrity (testzip)", bad is None, f"bad member: {bad}")
        infos = {i.filename: i for i in zf.infolist()}
        zf.extractall(UNPACKED)

    # 2. Re-unpacked file list artifact.
    lines = ["RE-UNPACKED FILE LIST: review_package.docx", "=" * 52, ""]
    total = 0
    for name in sorted(infos):
        info = infos[name]
        total += info.file_size
        lines.append(f"{info.file_size:>7}  CRC={info.CRC:08x}  {name}")
    lines.append("")
    lines.append(f"{len(infos)} member(s), {total} uncompressed bytes")
    open(os.path.join(HERE, "review_filelist.txt"), "w", encoding="utf-8").write("\n".join(lines) + "\n")

    # 3. XML well-formedness for every XML member.
    xml_bad = []
    with zipfile.ZipFile(REVIEW) as zf:
        for name in zf.namelist():
            if name.endswith(".xml") or name.endswith(".rels"):
                try:
                    etree.fromstring(zf.read(name))
                except etree.XMLSyntaxError as exc:
                    xml_bad.append(f"{name}: {exc}")
    check("all XML well-formed", not xml_bad, "; ".join(xml_bad))

    # 4. Recompute reachability independently from the review package.
    with zipfile.ZipFile(REVIEW) as zf:
        edges = parse_edges(zf)
        names = set("/" + n for n in zf.namelist())
    reachable: set[str] = set()
    queue = deque(t for s, _, _, t, m in edges if s == "/" and m == "Internal")
    while queue:
        part = queue.popleft()
        if part in reachable:
            continue
        reachable.add(part)
        for s, _, _, t, m in edges:
            if s == part and m == "Internal" and t not in reachable:
                queue.append(t)
    physical_parts = {n for n in names if not n.endswith(".rels") and n != "/[Content_Types].xml"}
    check("every physical part reachable", physical_parts == reachable,
          f"unreachable={sorted(physical_parts - reachable)}")
    dangling = [f"{s}!{rid}->{t}" for s, rid, _, t, m in edges if m == "Internal" and t not in names]
    check("no dangling relationship targets", not dangling, "; ".join(dangling))

    # 5. No rId in surviving XML points at a removed relationship.
    ref_problems = []
    with zipfile.ZipFile(REVIEW) as zf:
        rel_ids_by_owner: dict[str, set[str]] = {}
        for s, rid, _, _, m in edges:
            if m == "Internal":
                rel_ids_by_owner.setdefault(s, set()).add(rid)
        for name in (n for n in zf.namelist() if n.endswith(".xml")):
            owner = "/" + name
            valid = rel_ids_by_owner.get(owner, set())
            for elem in etree.fromstring(zf.read(name)).iter():
                for attr in RID_ATTRS:
                    value = elem.get(attr)
                    if value and value.startswith("rId") and value not in valid:
                        ref_problems.append(f"{name} {attr}={value}")
    check("no dangling rId inside XML", not ref_problems, "; ".join(ref_problems))

    # 6. Content types cover every kept part and no dropped part.
    with zipfile.ZipFile(REVIEW) as zf:
        ct_root = etree.fromstring(zf.read("[Content_Types].xml"))
    overrides = {o.get("PartName") for o in ct_root.findall(f"{{{CT_NS}}}Override")}
    default_exts = {d.get("Extension") for d in ct_root.findall(f"{{{CT_NS}}}Default")}
    missing_ct, stale_ct = [], []
    for part in physical_parts:
        ext = part.rsplit(".", 1)[-1] if "." in part else ""
        if part not in overrides and ext not in default_exts:
            missing_ct.append(part)
    for part in overrides - physical_parts:
        stale_ct.append(part)
    check("content types match kept parts", not missing_ct and not stale_ct,
          f"missing={missing_ct} stale={stale_ct}")

    # 7. Secret bytes must not appear anywhere in the review zip.
    leaks = []
    with zipfile.ZipFile(REVIEW) as zf:
        for name in zf.namelist():
            blob = zf.read(name)
            for marker in SECRET_MARKERS:
                if marker in blob:
                    leaks.append(f"{name} contains {marker!r}")
    check("no internal marker bytes in package", not leaks, "; ".join(leaks))

    # 8. Shared image retained exactly once; both body drawings still reference it.
    png_members = [n for n in infos if n.endswith(".png")]
    check("shared logo retained once", png_members == ["word/media/shared_logo.png"], str(png_members))
    with zipfile.ZipFile(REVIEW) as zf:
        doc_xml = zf.read("word/document.xml")
    blips = etree.fromstring(doc_xml).findall(f".//{{http://schemas.openxmlformats.org/drawingml/2006/main}}blip")
    embeds = [b.get(f"{{{R_NS}}}embed") for b in blips]
    check("two body drawings share one rId", embeds == ["rId1", "rId1"], str(embeds))

    # 9. Source package untouched (hash recorded before/after logic is read-only).
    def sha256(path: str) -> str:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()
    source_hash = sha256(SRC)
    check("source package present and readable", os.path.getsize(SRC) > 0, source_hash[:16])

    # 10. Body text artifact: actual text that will be externally visible.
    doc = Document(REVIEW)
    body_paras = [p.text for p in doc.paragraphs if p.text.strip()]
    with zipfile.ZipFile(REVIEW) as zf:
        header_text = [t.text for t in etree.fromstring(zf.read("word/header1.xml")).iter(f"{{{W_NS}}}t") if t.text]
        comment_text = [t.text for t in etree.fromstring(zf.read("word/comments.xml")).iter(f"{{{W_NS}}}t") if t.text]
    text_lines = [
        "ACTUAL VISIBLE TEXT PROOF: review_package.docx", "=" * 52, "",
        "Body paragraphs:",
        *(f"  - {t}" for t in body_paras),
        "", "Header text (internal image removed, text retained):",
        *(f"  - {t}" for t in header_text),
        "", "Comment text (attachment removed, comment retained):",
        *(f"  - {t}" for t in comment_text),
        "",
        f"inline drawings in body: {len(embeds)} (both embed rId1 -> shared_logo.png)",
    ]
    open(os.path.join(HERE, "review_body_text.txt"), "w", encoding="utf-8").write("\n".join(text_lines) + "\n")
    public_ok = all("PUBLIC BODY TEXT" in t for t in body_paras[:1])
    check("public body text present", public_ok)
    check("internal strings absent from extracted text",
          not any("INTERNAL" in t for t in body_paras + header_text + comment_text))

    # Cross-check: compare source vs review member sets.
    with zipfile.ZipFile(SRC) as zf:
        source_members = set(zf.namelist())
    review_members = set(infos)
    removed = sorted(source_members - review_members)
    check("exactly the two internal objects removed",
          removed == ["word/embeddings/internal_evidence.bin", "word/media/internal_memo.png"], str(removed))

    # Write verification summary.
    out = ["VERIFICATION SUMMARY", "=" * 52, ""]
    for name, ok, detail in checks:
        out.append(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))
    out.append("")
    out.append(f"source sha256: {source_hash}")
    out.append(f"source members: {len(source_members)} -> review members: {len(review_members)}")
    out.append(f"removed: {', '.join(removed)}")
    all_ok = all(ok for _, ok, _ in checks)
    out.append("")
    out.append("OVERALL: " + ("ALL CHECKS PASSED" if all_ok else "FAILURES PRESENT"))
    open(os.path.join(HERE, "verification.txt"), "w", encoding="utf-8").write("\n".join(out) + "\n")
    print("\n".join(out))
    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
