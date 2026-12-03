#!/usr/bin/env python3
# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.
"""
Offline wheel mirror candidate-order drill for CPython and free-threaded CPython.

This is the local, data-only acceptance drill for
:mod:`packaging.mirror` (job FB-20261204-WORK-57153). It never touches the
network: the two worker-node tag preference lists are expanded from the real
``packaging.tags`` machinery for frozen target descriptors, and every
artifact carries its own Core Metadata built with ``packaging.metadata``.

The arranged catalog mirrors the task scenario:

* ``mirrordemo-2.0.0-cp313-cp313-manylinux_...whl`` is the tag-best wheel for
  the regular CPython 3.13 node, but its own ``Requires-Python`` is
  ``==3.12.*`` -- it only allows a *different* Python version (3.12).
* The very same filename is supplied a second time as a different build
  (different caller artifact id, different metadata declaring
  ``Requires-Python: >=3.13``); each entity is judged on its own metadata.
* ``mirrordemo-1.9.0-py3-none-any.whl`` is the fallback pure-Python artifact
  with valid metadata but no ``Requires-Python`` at all.
* ``mirrordemo-1.7.0-cp313-abi3-...whl`` has matching tags but its metadata
  has not been obtained yet (``None``).

A final replay adds a native free-threaded wheel
(``cp313-cp313t`` per packaging's free-threaded tag model) to show the
free-threaded node's top preference being selected.

Run from the repository root:

    .venv/bin/python tasks/mirror_drill.py

The script exits non-zero if swapping/shuffling the processing order changes
the conclusions.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow running directly with a plain interpreter from a checkout without an
# editable install: packaging has no third-party dependencies.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from packaging import __version__ as packaging_version  # noqa: E402
from packaging.metadata import Metadata  # noqa: E402
from packaging.mirror import (  # noqa: E402
    MirrorArtifact,
    MirrorCandidate,
    MirrorOrdering,
    MirrorTarget,
    rank_mirror_candidates,
)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


# Frozen Linux x86_64 platform evidence shared by both worker nodes. The node
# lists below are the ordered compatible tag strings the pipeline receives.
LINUX_X86_64_PLATFORMS: tuple[str, ...] = (
    "manylinux_2_17_x86_64",
    "manylinux2014_x86_64",
    "linux_x86_64",
)

TOP_GIL_FILENAME = (
    "mirrordemo-2.0.0-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
)
TOP_THREADED_FILENAME = (
    "mirrordemo-2.1.0-cp313-cp313t-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
)
PURE_FILENAME = "mirrordemo-1.9.0-py3-none-any.whl"
PENDING_ABI3_FILENAME = "mirrordemo-1.7.0-cp313-abi3-manylinux_2_17_x86_64.whl"


def core_metadata(name: str, version: str, requires_python: str | None) -> Metadata:
    """Build a real Core Metadata document (validated by packaging)."""
    lines = ["Metadata-Version: 2.4", f"Name: {name}", f"Version: {version}"]
    if requires_python is not None:
        lines.append(f"Requires-Python: {requires_python}")
    lines.append("")
    return Metadata.from_email("\n".join(lines))


def build_targets() -> dict[str, MirrorTarget]:
    """The two worker nodes' targets: regular and free-threaded CPython 3.13."""
    return {
        "regular": MirrorTarget.for_cpython(
            "CPython 3.13 普通 GIL 节点",
            "3.13",
            free_threaded=False,
            platforms=LINUX_X86_64_PLATFORMS,
        ),
        "free_threaded": MirrorTarget.for_cpython(
            "CPython 3.13 自由线程节点 (cp313t ABI)",
            "3.13",
            free_threaded=True,
            platforms=LINUX_X86_64_PLATFORMS,
        ),
    }


def build_drill_artifacts() -> list[MirrorArtifact]:
    """The mandated four-entity catalog, in an intentionally non-ranked order."""
    return [
        MirrorArtifact(
            artifact_id="art-57153-pending-abi3-build-01",
            filename=PENDING_ABI3_FILENAME,
            metadata=None,  # 元数据尚未取得
        ),
        MirrorArtifact(
            artifact_id="art-57153-pure-fallback-1.9.0",
            filename=PURE_FILENAME,
            metadata=core_metadata("mirrordemo", "1.9.0", None),  # 无 RP 约束
        ),
        MirrorArtifact(
            artifact_id="art-57153-top-gil-narrow-rp312-build-02",
            filename=TOP_GIL_FILENAME,
            metadata=core_metadata(
                "mirrordemo", "2.0.0", "==3.12.*"
            ),  # 标签最优但只允许 3.12
        ),
        MirrorArtifact(
            artifact_id="art-57153-top-gil-same-name-fixed-build-03",
            filename=TOP_GIL_FILENAME,  # 同名 wheel, 另一次构建
            metadata=core_metadata(
                "mirrordemo", "2.0.0", ">=3.13"
            ),  # 自己的元数据声明兼容 3.13
        ),
    ]


def build_extended_artifacts() -> list[MirrorArtifact]:
    """Optional extra catalog with a native free-threaded wheel."""
    return [
        *build_drill_artifacts(),
        MirrorArtifact(
            artifact_id="art-57153-threaded-cp313t-2.1.0-build-04",
            filename=TOP_THREADED_FILENAME,
            metadata=core_metadata("mirrordemo", "2.1.0", ">=3.13"),
        ),
    ]


def _reason_codes(candidate: MirrorCandidate) -> str:
    return ", ".join(reason.value for reason in candidate.reasons) or "-"


def print_target_header(key: str, target: MirrorTarget) -> None:
    print(f"\n{'=' * 78}")
    print(f"目标 [{key}] {target.name}")
    print(
        f"  目标解释器版本(用于 Requires-Python): {target.python_version} "
        f"| 自由线程: {target.free_threaded}"
    )
    print(f"  节点有序标签清单共 {len(target.tag_order)} 条; 前 6 条偏好:")
    for rank, tag_string in enumerate(target.tag_order[:6]):
        print(f"    #{rank:<3d} {tag_string}")
    pure_ranks = [
        rank for rank, entry in enumerate(target.tag_order) if entry == "py3-none-any"
    ]
    print(f"  纯 Python 回退标签 py3-none-any 的偏好位次: {pure_ranks[0]}")


def print_ordering(ordering: MirrorOrdering) -> None:
    target = ordering.target
    print(f"\n  -- 合格候选次序 (按 {target.name} 的标签偏好) --")
    if not ordering.ranked:
        print("    (无合格制品)")
    for candidate in ordering.ranked:
        rp = (
            str(candidate.requires_python)
            if candidate.requires_python is not None
            else "未声明"
        )
        print(
            f"    #{candidate.position}  {candidate.artifact_id}\n"
            f"          文件: {candidate.filename}\n"
            f"          标签位次: {candidate.tag_rank} "
            f"命中标签: {candidate.matched_tag} | "
            f"元数据: {candidate.metadata_state.value} "
            f"Requires-Python: {rp} -> 目标兼容: {candidate.python_compatible}"
        )
    first = ordering.first
    if first is not None:
        print(f"  >> 实际首选: {first.artifact_id}")
        print(f"     文件: {first.filename}")
    else:
        print("  >> 实际首选: 无 (所有制品均被拒绝)")

    print("\n  -- 拒绝依据 (每件制品按自己的元数据独立判定) --")
    if not ordering.rejected:
        print("    (无拒绝制品)")
    for candidate in ordering.rejected:
        rank_text = (
            str(candidate.tag_rank) if candidate.tag_rank is not None else "无匹配"
        )
        print(
            f"    - {candidate.artifact_id}\n"
            f"      文件: {candidate.filename}\n"
            f"      结果: {candidate.metadata_state.value} | "
            f"标签位次: {rank_text}\n"
            f"      拒绝码: {_reason_codes(candidate)}\n"
            f"      依据: {candidate.detail}"
        )


def ordering_signature(
    ordering: MirrorOrdering,
) -> tuple[
    tuple[tuple[str, int | None, int | None], ...],
    tuple[tuple[str, str, tuple[str, ...], bool], ...],
]:
    """Order-independent canonical fingerprint used for replay comparison."""
    ranked_sig = tuple(
        (candidate.artifact_id, candidate.position, candidate.tag_rank)
        for candidate in ordering.ranked
    )
    verdict_sig = tuple(
        (
            candidate.artifact_id,
            candidate.metadata_state.value,
            tuple(reason.value for reason in candidate.reasons),
            candidate.eligible,
        )
        for candidate in ordering.verdicts()
    )
    return ranked_sig, verdict_sig


def replay_under_permutations(
    target: MirrorTarget, artifacts: list[MirrorArtifact]
) -> tuple[MirrorOrdering, bool, list[str]]:
    """Rank under original, reversed and identity-sorted input orders."""
    permutations: dict[str, list[MirrorArtifact]] = {
        "原始处理顺序": list(artifacts),
        "交换处理顺序(反转)": list(reversed(artifacts)),
        "按制品标识重排": sorted(artifacts, key=lambda artifact: artifact.artifact_id),
    }
    signatures: dict[str, object] = {}
    first_ids: dict[str, str | None] = {}
    for label, order in permutations.items():
        ordering = rank_mirror_candidates(target, order)
        signatures[label] = ordering_signature(ordering)
        first_ids[label] = ordering.first.artifact_id if ordering.first else None
    baseline_label = next(iter(permutations))
    baseline_sig = signatures[baseline_label]
    reproducible = all(sig == baseline_sig for sig in signatures.values())
    notes = [
        f"{label}: 首选={first_ids[label]}, 指纹一致={sig == baseline_sig}"
        for label, sig in signatures.items()
    ]
    return rank_mirror_candidates(target, artifacts), reproducible, notes


def main() -> int:
    print("packaging.mirror 离线 wheel 镜像候选次序演练")
    print(f"packaging 版本: {packaging_version} | Python: {sys.version.split()[0]}")

    targets = build_targets()
    artifacts = build_drill_artifacts()

    print("\n制品目录 (调用方分别提供制品标识、文件名与各自 Core Metadata):")
    for artifact in artifacts:
        meta = artifact.metadata
        if meta is None:
            meta_desc = "元数据尚未取得 (None)"
        elif isinstance(meta, Metadata):
            rp = meta.requires_python
            meta_desc = (
                f"Requires-Python={rp}" if rp is not None else "无 Requires-Python"
            )
        else:
            meta_desc = f"元数据以 {type(meta).__name__} 形式提供"
        print(f"  - [{artifact.artifact_id}] {artifact.filename}")
        print(f"      自有元数据: {meta_desc}")

    summary_first: dict[str, str | None] = {}
    all_reproducible = True
    for key, target in targets.items():
        print_target_header(key, target)
        ordering, reproducible, notes = replay_under_permutations(target, artifacts)
        print_ordering(ordering)
        print("\n  -- 顺序交换/重排复核 --")
        for note in notes:
            print(f"    {note}")
        print(
            f"  [{'OK' if reproducible else 'FAIL'}] "
            f"{key} 目标在三种处理顺序下结论可复核"
        )
        all_reproducible = all_reproducible and reproducible
        summary_first[key] = ordering.first.artifact_id if ordering.first else None

    # Part 3: add a native free-threaded wheel and replay the free-threaded
    # target (plus the regular target, which must still reject it by tags).
    extended = build_extended_artifacts()
    print(f"\n{'=' * 78}")
    print("扩展回放: 目录中加入自由线程原生轮包 cp313-cp313t-2.1.0")
    ft_target = targets["free_threaded"]
    ft_ordering, ft_repro, ft_notes = replay_under_permutations(ft_target, extended)
    print_ordering(ft_ordering)
    for note in ft_notes:
        print(f"  {note}")
    all_reproducible = all_reproducible and ft_repro

    reg_ordering_ext, reg_repro, _ = replay_under_permutations(
        targets["regular"], extended
    )
    print(
        "\n  扩展目录下普通目标首选仍为: "
        f"{reg_ordering_ext.first.artifact_id if reg_ordering_ext.first else None}"
    )
    threaded_verdict = reg_ordering_ext.get("art-57153-threaded-cp313t-2.1.0-build-04")
    print(f"  自由线程轮包在普通目标下被拒绝码: {_reason_codes(threaded_verdict)}")
    all_reproducible = all_reproducible and reg_repro

    print(f"\n{'=' * 78}")
    print("演练结论摘要")
    print(f"  普通 CPython 3.13 实际首选: {summary_first['regular']}")
    ft_base_first = summary_first["free_threaded"]
    print(f"  自由线程 CPython 3.13 实际首选(基础目录): {ft_base_first}")
    print(
        "  自由线程目标加入 cp313t 原生轮包后首选: "
        f"{ft_ordering.first.artifact_id if ft_ordering.first else None}"
    )
    print(f"  交换/重排处理顺序后结论可复核: {all_reproducible}")
    print(
        "  三类元数据可识别结果: "
        "无约束有效元数据=unconstrained(纯Python回退); "
        "未取得=pending(abi3 制品); "
        "确认不兼容=requires_python_incompatible(==3.12.* 顶标签轮包)"
    )

    return 0 if all_reproducible else 1


if __name__ == "__main__":
    raise SystemExit(main())
