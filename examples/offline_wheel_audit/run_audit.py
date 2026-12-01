"""Offline proof report for the release-bundle audit.

Run with::

    python examples/offline_wheel_audit/run_audit.py

It regenerates the fixtures, re-parses every file name with packaging, and
prints a Markdown report that keeps the two evidence layers separate:
conclusions provable from the name, and conclusions that required opening
the original archive.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from make_fixtures import DIR_A, DIR_B, main as build_fixtures  # noqa: E402
from offline_wheel_audit import (  # noqa: E402
    build,
    decide_dedup,
    expand_tags,
    inspect_archive,
    judge_compatibility,
    parse_artifact,
    scan_directories,
    surface_version_text,
)
from offline_wheel_audit.compat import (  # noqa: E402
    cpython_target_tags,
    pure_python_target_tags,
)

TARGETS = {
    "CPython 3.12 on manylinux x86_64": cpython_target_tags(
        (3, 12), ["cp312"], ["manylinux_2_17_x86_64", "manylinux2014_x86_64"]
    ),
    "CPython 3.12 on macOS arm64": cpython_target_tags(
        (3, 12), ["cp312"], ["macosx_11_0_arm64"]
    ),
    "pure Python 3 (any platform)": pure_python_target_tags((3, 0)),
}

# (file A, file B, why the surface reading is misleading)
SURFACE_TRAPS = [
    (
        "acme_router-2.4.0-py3-none-any.whl",
        "acme.router-2.4.0-py3-none-any.whl",
        "名字分隔符不同（下划线/点号），规范化后是同一个项目，肉眼易当成两个包",
    ),
    (
        "acme_router-2.4.0-py3-none-any.whl",
        "acme_router-2.4.0.0-py3-none-any.whl",
        "版本字串不同（2.4.0 vs 2.4.0.0），PEP 440 规范化后是同一版本，肉眼易当成两个版本",
    ),
    (
        "acme_router-2.4.0-1-py3-none-any.whl",
        "acme_router-2.4.0-2-py3-none-any.whl",
        "表面版本号完全相同，区别只在 build 段，误合并会丢掉应优先的 build 2",
    ),
]


def _line(char: str = "-") -> str:
    return char * 72


def report() -> str:
    build_fixtures()
    directories = [str(DIR_A), str(DIR_B)]
    records = scan_directories(directories)
    out: list[str] = []
    push = out.append

    push("# 离线 wheel/sdist 文件名审计 —— 证明原型")
    push("")
    push("解析全部复用 packaging 的公开函数，不联网、不依赖 pip。")
    push("")

    push("## 1. 仅凭文件名即可核对的发行身份")
    push("")
    push("| 目录 | 文件名 | 规范化名 | PEP440 版本 | 表面版本字串 | 类型 |")
    push("|---|---|---|---|---|---|")
    for record in records:
        if not record.is_parseable:
            push(f"| {record.directory} | {record.filename} | - | - | - | 解析失败 |")
            continue
        push(
            f"| {Path(record.directory).name} | {record.filename} | "
            f"{record.name} | {record.version} | {record.raw_version_text} | "
            f"{record.kind} |"
        )
    push("")
    push("文件名能直接确定：规范化项目名、PEP 440 版本、是否为 wheel/sdist、")
    push("build 标号，以及该文件名自我声明的全部兼容标签（标签本就是文件名的一段）。")
    push("")

    push("## 2. build 标号回查（PEP 427 第五段）")
    push("")
    for record in records:
        if record.kind != "wheel" or not record.is_parseable:
            continue
        info = build.explain_build(record)
        push(f"- `{record.filename}`  ->  {info}")
    push("")

    push("## 3. 压缩兼容标签展开（笛卡尔积）")
    push("")
    compressed_examples = {
        record.filename: record.tag_strings()
        for record in records
        if record.is_parseable and len(record.tags) > 1
    }
    for filename, expanded in compressed_examples.items():
        compressed = filename.split("-")[-1][:-4]
        push(f"- 压缩标签 `{compressed}` 展开为 {len(expanded)} 个三元组：")
        for tag in expanded:
            push(f"    - {tag}")
    demo = "cp310.cp311-cp310.cp311-manylinux_2_17_x86_64.manylinux2014_x86_64"
    push(f"- 额外演示 `parse_tag` 展开 `{demo}`：")
    for tag in sorted(str(tag) for tag in expand_tags(demo)):
        push(f"    - {tag}")
    push("")

    push("## 4. 对显式目标运行环境的兼容判定（离线、确定性）")
    push("")
    header = "| wheel | " + " | ".join(TARGETS) + " |"
    push(header)
    push("|" + "---|" * (len(TARGETS) + 1))
    for record in records:
        if record.kind != "wheel" or not record.is_parseable:
            continue
        cells = []
        for target_name, target_tags in TARGETS.items():
            verdict = judge_compatibility(
                record, target_tags, target_name=target_name
            )
            if verdict.supported:
                assert verdict.best_tag is not None
                cells.append(f"✓ {verdict.best_tag}")
            else:
                cells.append("✗ 不兼容")
        push(f"| {record.filename} | " + " | ".join(cells) + " |")
    push("")
    push("判定基于标签集合交集，按目标环境优先级取最佳标签；目标三元组均为显式传参，")
    push("不会因为审计机本身的解释器/平台而漂移。")
    push("")

    push("## 5. sdist 原文件核对（文件名给不出运行目标）")
    push("")
    push("源码包文件名只有 name/version，没有兼容标签；真实名称要开包读元数据。")
    push("")
    for record in records:
        if record.kind != "sdist" or not record.is_parseable:
            continue
        info = inspect_archive(record)
        push(f"- `{record.filename}`")
        push(f"    - 文件名声明名: {record.name!r}")
        push(f"    - 可读归档: {info.readable_archive}; sha256={info.sha256}")
        push(f"    - 包内 PKG-INFO/METADATA 的 Name: {info.metadata_name!r}")
    push("")

    push("## 6. 去重/合并决策（区分证据来源）")
    push("")
    for decision in decide_dedup(records):
        push(f"### {decision.action.value}: `{decision.filename}`")
        push(decision.rationale)
        for record in decision.records:
            push(f"- 记录: {record.path}")
        inspection = decision.inspections
        if inspection:
            for path, info in inspection.items():
                if info.sha256:
                    push(f"    - sha256={info.sha256[:16]}…")
                if info.tags_agree_with_filename is not None:
                    push(
                        "    - WHEEL 元数据标签与文件名一致: "
                        f"{info.tags_agree_with_filename}"
                    )
                if info.metadata_tags:
                    push(
                        "    - 元数据内标签: "
                        + ", ".join(sorted(map(str, info.metadata_tags)))
                    )
                if info.error:
                    push(f"    - 检查错误: {info.error}")
        push("")

    push("## 7. 最容易凭表面版本号出错的组合")
    push("")
    for left, right, why in SURFACE_TRAPS:
        left_rec = parse_artifact(".", left)
        right_rec = parse_artifact(".", right)
        push(_line())
        push(f"A: `{left}`")
        push(f"B: `{right}`")
        push(f"- 陷阱: {why}")
        push(
            f"- 表面版本字串: {surface_version_text(left)!r} vs "
            f"{surface_version_text(right)!r}"
        )
        if left_rec.is_parseable and right_rec.is_parseable:
            same_identity = left_rec.identity == right_rec.identity
            push(
                f"- 规范化名: {left_rec.name!r} vs {right_rec.name!r}; "
                f"规范化版本: {left_rec.identity.version} vs "
                f"{right_rec.identity.version}"
            )
            push(f"- 重新解析后的身份键相同: {same_identity}")
            if left_rec.build_number != right_rec.build_number:
                push(
                    "- build 标号不同: "
                    f"{left_rec.build_number} vs {right_rec.build_number}；"
                    "按 PEP 427 应取 build 更大者，而非当作重复合并"
                )
            if frozenset(left_rec.tags) != frozenset(right_rec.tags):
                push(
                    "- 标签集合不同: "
                    f"{left_rec.tag_strings()} vs {right_rec.tag_strings()}"
                )
        else:
            failed = left_rec if not left_rec.is_parseable else right_rec
            push(f"- 文件名解析失败: {failed.parse_error}")
        push("")

    push("## 8. 证据边界总结")
    push("")
    push("**仅凭文件名即可核对**")
    push("- 规范化项目名与 PEP 440 版本（含 build 段）、wheel 与 sdist 之分")
    push("- 文件名声明的兼容标签，并可用 parse_tag 展开压缩标签集")
    push("- 同身份下 build 标号的先后、不同目标标签对应的多个文件名")
    push("")
    push("**必须拿到原文件才敢下结论**")
    push("- 两个同名记录是否字节相同：需计算 SHA-256（文件名无法证明）")
    push("- 文件名标签是否属实：需读取 .dist-info/WHEEL 的 Tag 行比对")
    push("- sdist 的真实 Name/Version：需读包内 PKG-INFO/METADATA")
    push("- 包是否损坏、是否为可解包的合法归档")
    push("")
    push("> 名实不符样本：`acme_router-2.4.0-cp312-cp312-manylinux_2_17_x86_64.whl`")
    push("> 文件名声称 manylinux，但 release_b 副本的 WHEEL 元数据写的是 macosx，")
    push("> 文件名审计无法发现，只有第 6 节的归档层检查会标记 tags_agree_with_filename=False。")
    push("")
    return "\n".join(out)


if __name__ == "__main__":
    print(report())
