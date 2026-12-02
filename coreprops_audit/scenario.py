"""End-to-end scenario:

1. Register two template versions (with / without a core-properties part).
2. Delivery d1 (no-props template): preview generated, formal render done,
   but persisting fails -> ``persist_failed``.
3. Interleaved delivery d2 (with-props template): preview + publish succeed.
4. A naive raw-python-docx render shows what the library defaults would leak.
5. Retry d1 -> success, two distribution copies.
6. Reopen everything and reconcile OPC facts against provenance records.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
from pathlib import Path

import docx

from .service import LIBRARY_DEFAULTS, FileService, package_has_core_part, sha256_of
from .templates import TEMPLATE_VALUES, build_templates
from .verify import inspect_docx, reconcile

T1 = dt.datetime(2026, 12, 2, 9, 0, 0, tzinfo=dt.timezone.utc)
T2 = dt.datetime(2026, 12, 2, 10, 0, 0, tzinfo=dt.timezone.utc)
T3 = dt.datetime(2026, 12, 2, 11, 0, 0, tzinfo=dt.timezone.utc)


def naive_render(template_path: Path, out_path: Path) -> None:
    """What happens with no provenance policy: merely touching
    ``core_properties`` materializes library defaults into the output."""
    document = docx.Document(str(template_path))
    _ = document.core_properties  # preview-style read access
    document.save(str(out_path))


def run_scenario(root: Path) -> list[str]:
    root = Path(root)
    if root.exists():
        shutil.rmtree(root)
    work = root / "work"
    out = root / "out"
    (out / "d2").mkdir(parents=True)

    problems: list[str] = []
    clock = lambda: T1  # noqa: E731
    service = FileService(work, clock=clock)

    # 1. templates + registration
    tpl_with, tpl_without = build_templates(root / "templates")
    reg_a = service.register_template(tpl_with, "tpl-a@v1")
    reg_b = service.register_template(tpl_without, "tpl-b@v1")
    assert reg_a["has_core_props_part"] and not reg_b["has_core_props_part"]
    template_hashes = {p: sha256_of(p) for p in (tpl_with, tpl_without)}

    # 2. delivery d1: preview ok, persist fails (target dir does not exist)
    d1_params = {
        "core_props": {"title": "Review Copy B", "author": "Release Bot"},
        "generated_at": T1.isoformat(),
    }
    service.preview("d1", "tpl-b@v1", d1_params)
    d1_dests = [out / "d1" / "copy-1.docx", out / "d1" / "copy-2.docx"]
    d1 = service.publish("d1", d1_dests)
    assert d1["status"] == "persist_failed", d1

    # 3. interleaved delivery d2 from the other template: succeeds
    d2_params = {
        "core_props": {"subject": "Formal Release A", "modified": T3.isoformat()},
        "generated_at": T2.isoformat(),
    }
    service.preview("d2", "tpl-a@v1", d2_params)
    d2_dest = out / "d2" / "copy-1.docx"
    d2 = service.publish("d2", [d2_dest])
    assert d2["status"] == "delivered", d2
    d2_props_before_retry = inspect_docx(d2_dest)["props"]

    # 4. naive reference render from the no-props template
    naive = out / "naive-reference.docx"
    naive_render(tpl_without, naive)

    # 5. retry d1 after the directory appears -> two distribution copies
    (out / "d1").mkdir()
    d1 = service.retry("d1", d1_dests)
    assert d1["status"] == "delivered", d1

    # 6. verification -----------------------------------------------------

    # 6a. templates untouched by previews/publishes
    for path, digest in template_hashes.items():
        if sha256_of(path) != digest:
            problems.append(f"template mutated on disk: {path}")
    if package_has_core_part(tpl_without):
        problems.append("no-props template gained a core part")
    if not package_has_core_part(tpl_with):
        problems.append("with-props template lost its core part")

    # 6b. naive render really does leak library defaults
    naive_props = inspect_docx(naive)["props"]
    for field_name, default in LIBRARY_DEFAULTS.items():
        if str(naive_props.get(field_name)) != str(default):
            problems.append(f"naive render: expected leaked default {field_name}={default!r}")
    naive_modified = naive_props.get("modified", "")
    if not naive_modified.startswith("2026-12-02"):
        problems.append(f"naive render: modified should be render-time now(), got {naive_modified}")

    # 6c. every delivered file reconciles with its provenance manifest
    deliveries = service.registry["deliveries"]
    for delivery_id, dests in (("d1", d1_dests), ("d2", [d2_dest])):
        provenance = deliveries[delivery_id]["provenance"]
        for dest in dests:
            manifest = json.loads(Path(dest).with_suffix(".provenance.json").read_text())
            if manifest != provenance:
                problems.append(f"{delivery_id}: sidecar manifest diverges from registry")
            reconcile(inspect_docx(dest), provenance, problems, delivery_id)

    # 6d. a library default may only appear when the provenance record says
    # so explicitly; it must never be attributed to a template that has no
    # core-properties part.
    for delivery_id, dests in (("d1", d1_dests), ("d2", [d2_dest])):
        record = deliveries[delivery_id]
        template_has_part = service.registry["templates"][record["version_id"]][
            "has_core_props_part"
        ]
        for dest in dests:
            props = inspect_docx(dest)["props"]
            for field_name, default in LIBRARY_DEFAULTS.items():
                if str(props.get(field_name)) != str(default):
                    continue
                source = record["provenance"]["fields"][field_name]["source"]
                if source == "template" and not template_has_part:
                    problems.append(
                        f"{delivery_id} {dest}: library default misattributed to template: {field_name}"
                    )
                if source not in (
                    "template",
                    "publish-params",
                    "service-explicit-default",
                    "service-explicit-empty",
                ):
                    problems.append(
                        f"{delivery_id} {dest}: library default leaked unrecorded: {field_name}"
                    )

    # 6e. retry consistency + non-pollution
    props_c1 = inspect_docx(d1_dests[0])["props"]
    props_c2 = inspect_docx(d1_dests[1])["props"]
    if props_c1 != props_c2:
        problems.append("d1 distribution copies diverge")
    if props_c1.get("created") != "2026-12-02T09:00:00Z":
        problems.append(f"d1 created should come from the service clock T1, got {props_c1.get('created')}")
    if inspect_docx(d2_dest)["props"] != d2_props_before_retry:
        problems.append("d1 retry polluted d2 delivery")
    d2_props = inspect_docx(d2_dest)["props"]
    if d2_props.get("title") != TEMPLATE_VALUES["title"]:
        problems.append("d2 title should come from the template")
    if d2_props.get("created") != "2001-02-03T04:05:06Z":
        problems.append(f"d2 created should come from the template, got {d2_props.get('created')}")
    if d2_props.get("modified") != "2026-12-02T11:00:00Z":
        problems.append(f"d2 modified should come from publish params, got {d2_props.get('modified')}")

    return problems


def report(root: Path) -> str:
    root = Path(root)
    service = FileService(root / "work")
    lines = []
    for version_id, record in service.registry["templates"].items():
        lines.append(
            f"template {version_id}: core-part={'yes' if record['has_core_props_part'] else 'NO'}"
            f" sha256={record['sha256'][:12]}..."
        )
    for delivery_id, record in service.registry["deliveries"].items():
        lines.append(f"\ndelivery {delivery_id}: status={record['status']} version={record['version_id']}")
        for dest in record["destinations"]:
            inspection = inspect_docx(dest)
            lines.append(
                f"  {dest}\n    OPC: part={inspection['has_core_part']}"
                f" content-type={inspection['has_content_type_override']}"
                f" package-rel={inspection['has_package_relationship']}"
            )
            fields = record["provenance"]["fields"]
            for name in ("title", "author", "subject", "revision", "created", "modified", "last_modified_by"):
                shown = inspection["props"].get(name, "<empty>")
                lines.append(f"    {name:16} {shown!r:36} <- {fields[name]['source']}")
    naive = root / "out" / "naive-reference.docx"
    if naive.exists():
        inspection = inspect_docx(naive)
        lines.append(f"\nnaive render (no provenance policy): {naive}")
        lines.append(
            f"    OPC: part={inspection['has_core_part']}"
            f" content-type={inspection['has_content_type_override']}"
            f" package-rel={inspection['has_package_relationship']}"
        )
        for name in ("title", "last_modified_by", "revision", "created", "modified"):
            lines.append(
                f"    {name:16} {inspection['props'].get(name, '<empty>')!r:36} <- library-default"
            )
    return "\n".join(lines)


def main() -> int:
    root = Path(__file__).resolve().parent.parent / "build" / "coreprops-audit"
    problems = run_scenario(root)
    print(report(root))
    print()
    if problems:
        print("PROBLEMS:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("AUDIT OK: all OPC facts reconcile with provenance records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
