"""Tests for the safe YAML export / admission pipeline."""

import os

import pytest
import yaml

from secure_export import (
    AdmissionDumper,
    AdmissionLoader,
    CustomTag,
    ValidationError,
    export_configuration,
    load_policy,
)
from secure_export.cli import main as cli_main


MANIFEST = """
name: test-consumer
allow_custom_tags: false
allowed_tags:
  - "!secret"
  - "!endpoint"
allowed_types: [str, int, float, bool, none, list, dict]
"""

COMPLIANT = """
service: billing
version: 12
enabled: true
defaults: &defaults
  retries: 3
  region: cn-1
primary:
  <<: *defaults
  token: !secret vault:billing/token
"""

UNSUPPORTED_TAG = """
service: draft
credentials:
  api_key: !vault-ref kv/data/billing#api_key
"""

PYTHON_TAG = """
service: legacy
payload: !!python/object/apply:os.system ["echo no"]
"""

ANCHOR_DOC = """
pool: &pool
  min: 2
  max: 10
read_pool: *pool
write_pool: *pool
"""


@pytest.fixture
def policy():
    return load_policy(MANIFEST)


def write(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_custom_tag_is_captured_inertly_with_location(policy):
    loaded = yaml.load(COMPLIANT, Loader=AdmissionLoader)
    token = loaded["primary"]["token"]
    assert isinstance(token, CustomTag)
    assert token.tag == "!secret"
    assert token.value == "vault:billing/token"
    assert token.line and token.column
    assert policy.tag_allowed("!secret")
    assert not policy.tag_allowed("!vault-ref")


def test_python_tag_is_hard_rejected_not_constructed(policy):
    with pytest.raises(yaml.constructor.ConstructorError) as exc:
        yaml.load(PYTHON_TAG, Loader=AdmissionLoader)
    assert "python-specific tag" in str(exc.value)
    assert exc.value.problem_mark.line == 2


def test_compliant_doc_is_published_and_roundtrips(tmp_path, policy):
    src = write(tmp_path, "ok.yaml", COMPLIANT)
    dst = str(tmp_path / "out" / "ok.yaml")
    result = export_configuration(src, dst, policy)

    assert result.published and result.report.ok
    assert os.path.exists(dst)
    # The published artifact reloads through the safe loader and matches.
    artifact = yaml.load(open(dst, encoding="utf-8"), Loader=AdmissionLoader)
    assert artifact["service"] == "billing"
    assert isinstance(artifact["primary"]["token"], CustomTag)


def test_unsupported_tag_is_rejected_with_location_and_not_published(tmp_path, policy):
    src = write(tmp_path, "bad.yaml", UNSUPPORTED_TAG)
    dst = str(tmp_path / "published" / "bad.yaml")
    original = tmp_path.joinpath("bad.yaml").read_bytes()

    result = export_configuration(src, dst, policy)

    assert not result.published
    assert not os.path.exists(dst)
    assert len(result.report.problems) == 1
    problem = result.report.problems[0]
    assert problem.code == "tag_not_allowed"
    assert problem.tag == "!vault-ref"
    assert problem.line == 3 and problem.column == 12
    # Original input is preserved byte-for-byte.
    assert tmp_path.joinpath("bad.yaml").read_bytes() == original

    with pytest.raises(ValidationError) as exc:
        result.raise_if_invalid()
    assert exc.value.report is result.report


def test_failed_export_preserves_preexisting_destination(tmp_path, policy):
    src = write(tmp_path, "bad.yaml", UNSUPPORTED_TAG)
    dst = tmp_path / "artifact.yaml"
    dst.write_text("PRE-EXISTING", encoding="utf-8")

    result = export_configuration(src, str(dst), policy)

    assert not result.published
    assert dst.read_text(encoding="utf-8") == "PRE-EXISTING"


def test_python_tag_draft_is_rejected_and_original_kept(tmp_path, policy):
    src = write(tmp_path, "legacy.yaml", PYTHON_TAG)
    original = tmp_path.joinpath("legacy.yaml").read_bytes()
    dst = str(tmp_path / "legacy-out.yaml")

    result = export_configuration(src, dst, policy)

    assert not result.published
    assert not os.path.exists(dst)
    assert result.report.problems[0].code == "unsafe_or_invalid_yaml"
    assert tmp_path.joinpath("legacy.yaml").read_bytes() == original


def test_actual_type_check_blocks_unlisted_type(tmp_path):
    strict = load_policy("""
name: strict
allowed_types: [str, int, bool, none, list, dict]
""")
    # float is intentionally omitted from allowed_types.
    src = write(tmp_path, "typed.yaml", "ratio: 2.5\n")
    result = export_configuration(src, str(tmp_path / "out.yaml"), strict)
    assert not result.published
    assert result.report.problems[0].code == "type_not_allowed"
    assert "float" in result.report.problems[0].message


def test_anchor_alias_shared_meaning_is_preserved(tmp_path, policy):
    src = write(tmp_path, "anchors.yaml", ANCHOR_DOC)
    result = export_configuration(src, str(tmp_path / "out.yaml"), policy)
    assert result.published

    loaded = yaml.load(ANCHOR_DOC, Loader=AdmissionLoader)
    assert loaded["read_pool"] is loaded["write_pool"] is loaded["pool"]

    reloaded = yaml.load(
        yaml.dump(loaded, Dumper=AdmissionDumper, sort_keys=False),
        Loader=AdmissionLoader,
    )
    assert reloaded["read_pool"] is reloaded["write_pool"] is reloaded["pool"]

    anchor = result.anchor_checks[0]
    assert anchor.anchor == "pool"
    assert anchor.alias_count == 2
    assert anchor.shared_identity_preserved


def test_anchor_control_comparison_reports_sharing(tmp_path, policy):
    src = write(tmp_path, "anchors.yaml", ANCHOR_DOC)
    result = export_configuration(src, str(tmp_path / "out.yaml"), policy)
    assert result.anchor_checks and all(
        check.shared_identity_preserved for check in result.anchor_checks
    )


def test_policy_rejects_unknown_type_name():
    with pytest.raises(ValueError):
        load_policy("name: x\nallowed_types: [complex]\n")


def test_policy_manifest_must_be_safe_yaml():
    # A manifest trying to construct a Python object fails under SafeLoader.
    with pytest.raises(yaml.YAMLError):
        load_policy("evil: !!python/object/apply:os.system ['x']\n")


def test_cli_exit_code_and_json(tmp_path, policy, capsys):
    manifest = write(tmp_path, "policy.yaml", MANIFEST)
    good = write(tmp_path, "good.yaml", COMPLIANT)
    bad = write(tmp_path, "bad.yaml", UNSUPPORTED_TAG)
    out_dir = tmp_path / "out"

    code = cli_main([good, bad, "--manifest", manifest,
                     "--output-dir", str(out_dir), "--json"])
    assert code == 1
    captured = capsys.readouterr().out
    assert '"published": true' in captured
    assert '"published": false' in captured
    assert "tag_not_allowed" in captured
    assert (out_dir / "good.yaml").exists()
    assert not (out_dir / "bad.yaml").exists()
