from __future__ import annotations

from packaging.tags import Tag

from offline_wheel_audit.records import (
    UnsupportedArtifact,
    parse_artifact,
    surface_version_text,
)

WHEEL = "acme_router-2.4.0-2-py2.py3-none-manylinux_2_17_x86_64.whl"


def test_wheel_record_expands_compressed_tags():
    record = parse_artifact("dir", WHEEL)
    assert record.is_parseable
    assert record.kind == "wheel"
    assert record.name == "acme-router"
    assert str(record.version) == "2.4.0"
    assert record.build_number == 2
    assert record.build_suffix == ""
    assert record.tags == frozenset(
        {
            Tag("py2", "none", "manylinux_2_17_x86_64"),
            Tag("py3", "none", "manylinux_2_17_x86_64"),
        }
    )


def test_surface_version_keeps_literal_spelling():
    assert surface_version_text("acme_router-2.4.0.0-py3-none-any.whl") == "2.4.0.0"
    assert surface_version_text("acme_router-2.4.0.tar.gz") == "2.4.0"


def test_identity_canonicalizes_version_and_name():
    dotted = parse_artifact("d", "acme.router-2.4.0.0-py3-none-any.whl")
    underscore = parse_artifact("d", "acme_router-2.4.0-py3-none-any.whl")
    assert dotted.identity == underscore.identity
    assert dotted.identity.version == "2.4"


def test_wheel_and_sdist_are_distinct_kinds_even_at_same_identity_text():
    wheel = parse_artifact("d", "acme_router-2.4.0-py3-none-any.whl")
    sdist = parse_artifact("d", "acme_router-2.4.0.tar.gz")
    assert wheel.identity.kind == "wheel"
    assert sdist.identity.kind == "sdist"
    assert wheel.identity != sdist.identity


def test_malformed_wheel_name_is_recorded_not_raised():
    record = parse_artifact("d", "not-a-valid-wheel.whl")
    assert not record.is_parseable
    assert record.parse_error is not None


def test_unsupported_extension_is_flagged():
    record = parse_artifact("d", "acme_router-2.4.0.tar.xz")
    assert record.kind == "unknown"
    assert not record.is_parseable
    assert isinstance(record.parse_error, str)


def test_build_suffix_is_preserved():
    record = parse_artifact("d", "acme_router-2.4.0-3abc-py3-none-any.whl")
    assert record.build_number == 3
    assert record.build_suffix == "abc"
