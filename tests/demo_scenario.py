"""Offline walk-through of the per-job approval gateway.

Run directly:  .venv/bin/python tests/demo_scenario.py

It uses the in-memory Popen doubles exclusively, so no real unpacker is
started and no network is touched.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rarfile.errors import RarCannotExec  # noqa: E402

from rar_gateway import (  # noqa: E402
    GovernedArchive,
    JobPolicy,
    RecordingPopenFactory,
    ToolGate,
)

FILES = os.path.join(os.path.dirname(__file__), "..", "test", "files")
COMPRESSED_ARCHIVE = os.path.join(FILES, "rar2-unix-owner.rar")
COMPRESSED_MEMBER = "file.txt"
SUBDIR_ARCHIVE = os.path.join(FILES, "rar3-subdirs.rar")


def heading(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def report(policy: JobPolicy) -> None:
    probes = [(e.tool, e.allowed) for e in policy.probes()]
    print(f"  probes (capability only)     : {probes}")
    print(f"  approved extraction spawns   : {policy.spawn_count()}")
    print(f"  denied spawns                : {len(policy.denied_spawns())}")


def main() -> None:
    factory = RecordingPopenFactory(
        probe_output={"bsdtar": b"bsdtar 3.5.3 (stub)\n",
                      "unrar": b"UNRAR 6.20 (stub)\n"}
    )

    heading("Directory listing survives with NO external tool installed")
    no_tool = JobPolicy.create("listing", approved_tools=(), detectable_tools=())
    with ToolGate(factory).install() as gate:
        with gate.activate(no_tool):
            archive = GovernedArchive(SUBDIR_ARCHIVE)
            views = archive.list_members()
            directories = [v.filename for v in views if v.kind == "directory"]
            direct = [v.filename for v in views if v.kind == "direct"]
            print(f"  members parsed              : {len(views)}")
            print(f"  directory entries (sample)  : {directories[:3]}")
            print(f"  directly readable (sample)  : {direct[:3]}")
            print(f"  tool processes started      : {factory.call_count()}")

    heading("Job A: normal archive, bsdtar approved and available")
    gate = ToolGate(factory).install()
    job_a = JobPolicy.create(
        "job-A-normal", approved_tools={"bsdtar"}, detectable_tools={"bsdtar"}
    )
    with gate.activate(job_a):
        archive = GovernedArchive(COMPRESSED_ARCHIVE, crc_check=False)
        data = archive.read(COMPRESSED_MEMBER)
        print(f"  external member read bytes  : {data!r}")
    report(job_a)

    heading("Job B: same process, approval withdrawn (tool still installed)")
    job_b = JobPolicy.create(
        "job-B-tightened", approved_tools=frozenset(), detectable_tools={"bsdtar"}
    )
    with gate.activate(job_b):
        archive = GovernedArchive(COMPRESSED_ARCHIVE, crc_check=False)
        try:
            archive.read(COMPRESSED_MEMBER)
        except RarCannotExec as exc:
            print(f"  launch blocked              : {exc}")
    report(job_b)
    print("  -> probe succeeded under B but spawn count stays 0; the only")
    print("     real spawn belongs to A and must not authorize B.")

    heading("Job C: preferred tool unavailable, fallback must still be approved")
    job_c = JobPolicy.create(
        "job-C-fallback",
        approved_tools={"unrar", "bsdtar"},
        detectable_tools={"bsdtar"},  # unrar temporarily missing
    )
    with gate.activate(job_c):
        archive = GovernedArchive(COMPRESSED_ARCHIVE, crc_check=False)
        data = archive.read(COMPRESSED_MEMBER)
        print(f"  read via fallback bytes     : {data!r}")
    report(job_c)

    heading("Job D: fallback exists on disk but is not approved")
    job_d = JobPolicy.create(
        "job-D-no-fallback",
        approved_tools={"unrar"},
        detectable_tools={"bsdtar"},
    )
    with gate.activate(job_d):
        try:
            GovernedArchive(COMPRESSED_ARCHIVE, crc_check=False).read(COMPRESSED_MEMBER)
        except RarCannotExec as exc:
            print(f"  launch blocked              : {exc}")
    report(job_d)
    gate.uninstall()

    heading("Observability: current-job vs historical-only")
    print(f"  total real extraction processes (all jobs): {factory.call_count('spawn')}")
    print("  probe events  = historical capability facts (tool present/working)")
    print("  spawn events  = current-job actions; only these prove execution")


if __name__ == "__main__":
    main()
