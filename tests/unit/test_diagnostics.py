import jsonschema
import pytest

from check_jsonschema import diagnostics
from check_jsonschema.parsers import FailedFileLoadError, ParseError


def test_relative_file_identifier_inside_cwd(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    target = tmp_path / "subdir" / "instance.yaml"
    assert diagnostics.relative_file_identifier(target) == "subdir/instance.yaml"
    assert (
        diagnostics.relative_file_identifier(str(target)) == "subdir/instance.yaml"
    )


def test_relative_file_identifier_outside_cwd(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    outside = tmp_path.parent / "elsewhere" / "secret-name.toml"
    assert diagnostics.relative_file_identifier(outside) == "secret-name.toml"


def test_relative_file_identifier_stdin():
    assert diagnostics.relative_file_identifier("<stdin>") == "<stdin>"


def test_parse_error_category_uses_cause_type():
    cause = ParseError("line 3 column 8: bad token")
    wrapped = FailedFileLoadError("Failed to parse x")
    wrapped.__cause__ = cause
    assert diagnostics.parse_error_category(wrapped) == type(cause).__name__


def test_parse_error_category_without_cause():
    err = ParseError("something went wrong")
    assert diagnostics.parse_error_category(err) == "ParseError"


def test_validation_error_category_uses_validator_keyword():
    validator = jsonschema.Draft7Validator(
        {"properties": {"port": {"type": "integer", "minimum": 1024}}}
    )
    err = next(validator.iter_errors({"port": 80}))
    assert diagnostics.validation_error_category(err) == "minimum"


def test_validation_error_category_falls_back_to_schema():
    class _FakeError:
        validator = None

    assert diagnostics.validation_error_category(_FakeError()) == "schema"
