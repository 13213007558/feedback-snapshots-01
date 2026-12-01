from __future__ import annotations

from packaging.tags import Tag

from offline_wheel_audit.build import build_precedence, explain_build
from offline_wheel_audit.compat import (
    cpython_target_tags,
    expand_tags,
    judge_compatibility,
    pure_python_target_tags,
)
from offline_wheel_audit.records import parse_artifact


def test_explain_build_present_and_absent():
    with_build = parse_artifact("d", "pkg-1.0-5ab-py3-none-any.whl")
    without_build = parse_artifact("d", "pkg-1.0-py3-none-any.whl")
    info = explain_build(with_build)
    assert info.present and info.number == 5 and info.suffix == "ab"
    assert not explain_build(without_build).present


def test_build_precedence_prefers_present_then_higher_number():
    none = parse_artifact("d", "pkg-1.0-py3-none-any.whl")
    one = parse_artifact("d", "pkg-1.0-1-py3-none-any.whl")
    two = parse_artifact("d", "pkg-1.0-2-py3-none-any.whl")
    assert sorted([none, one, two], key=build_precedence) == [none, one, two]


def test_expand_tags_is_cartesian_product():
    tags = expand_tags("py2.py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64")
    assert len(tags) == 4
    assert Tag("py3", "none", "manylinux2014_x86_64") in tags


def test_judge_compatibility_matches_and_rejects():
    linux = parse_artifact(
        "d", "pkg-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"
    )
    linux_target = cpython_target_tags(
        (3, 12), ["cp312"], ["manylinux_2_17_x86_64"]
    )
    mac_target = cpython_target_tags((3, 12), ["cp312"], ["macosx_11_0_arm64"])
    ok = judge_compatibility(linux, linux_target, target_name="linux")
    bad = judge_compatibility(linux, mac_target, target_name="mac")
    assert ok.supported and ok.best_tag == Tag("cp312", "cp312", "manylinux_2_17_x86_64")
    assert not bad.supported and bad.rank is None


def test_pure_python_wheel_matches_any_platform_target():
    pure = parse_artifact("d", "pkg-1.0-py3-none-any.whl")
    report = judge_compatibility(pure, pure_python_target_tags((3, 0)))
    assert report.supported
    assert report.best_tag == Tag("py3", "none", "any")
