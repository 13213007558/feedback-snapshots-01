import json

import pytest

SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema",
    "type": "object",
    "properties": {
        "service": {
            "type": "object",
            "properties": {
                "port": {
                    "type": "integer",
                    "minimum": 1024,
                }
            },
            "required": ["port"],
        }
    },
    "required": ["service"],
}

# parses fine, but fails the "minimum" rule with a sample value in its message
YAML_INSTANCE = "service:\n  name: demo\n  port: 80\n"
# does not parse; the parser message carries the original line/column info
TOML_INSTANCE = "[service\nname = \"demo\"\n"

YAML_NAME = "good_parse_bad_schema.yaml"
TOML_NAME = "bad_parse.toml"


@pytest.fixture
def sample_files(tmp_path):
    (tmp_path / "schema.json").write_text(json.dumps(SCHEMA))
    (tmp_path / YAML_NAME).write_text(YAML_INSTANCE)
    (tmp_path / TOML_NAME).write_text(TOML_INSTANCE)
    return tmp_path


def _run(run_line, base, order, output_format, shared):
    args = ["check-jsonschema", "-o", output_format, "--schemafile", "schema.json"]
    if shared:
        args.append("--shared-diagnostics")
    args.extend(order)
    return run_line(args)


@pytest.mark.parametrize("output_format", ["text", "json"])
@pytest.mark.parametrize(
    "order",
    [
        (YAML_NAME, TOML_NAME),
        (TOML_NAME, YAML_NAME),
    ],
)
def test_shared_diagnostics_exit_code_and_counts(
    run_line, sample_files, monkeypatch, output_format, order
):
    monkeypatch.chdir(sample_files)

    shared_res = _run(run_line, sample_files, order, output_format, True)
    local_res = _run(run_line, sample_files, order, output_format, False)

    # exit meaning is preserved in both modes and both orders
    assert shared_res.exit_code == 1
    assert local_res.exit_code == 1

    if output_format == "json":
        shared = json.loads(shared_res.stdout)
        local = json.loads(local_res.stdout)

        # one rule failure and one parse failure regardless of file order
        assert len(shared["errors"]) == 1
        assert len(shared["parse_errors"]) == 1
        assert len(local["errors"]) == 1
        assert len(local["parse_errors"]) == 1

        validation_item = shared["errors"][0]
        parse_item = shared["parse_errors"][0]

        # shared output only carries the agreed fields
        assert validation_item == {
            "filename": YAML_NAME,
            "path": "$.service.port",
            "category": "minimum",
            "has_sub_errors": False,
        }
        assert parse_item == {
            "filename": TOML_NAME,
            "category": "TOMLDecodeError",
        }

        # local output retains the original, sensitive detail
        assert "80" in local["errors"][0]["message"]
        assert TOML_NAME in local["parse_errors"][0]["message"]
    else:
        # the text report surfaces one rule failure and one parse failure each
        for res in (shared_res, local_res):
            assert res.stdout.count("Schema validation errors") == 1
            assert res.stdout.count("failed to parse") == 1

        # shared text shows identifiers, paths, and categories only
        assert f"{YAML_NAME}::$.service.port: [minimum]" in shared_res.stdout
        assert f"{TOML_NAME}: [TOMLDecodeError]" in shared_res.stdout
        assert "80" not in shared_res.stdout
        assert "line 1" not in shared_res.stdout
        assert str(sample_files) not in shared_res.stdout

        # local text retains the sample value and the parser line info
        assert "80 is less than the minimum" in local_res.stdout
        assert "line 1" in local_res.stdout


def test_shared_diagnostics_hides_absolute_prefix(run_line, sample_files):
    # invoke with absolute paths but require relative identifiers in output
    abs_yaml = str(sample_files / YAML_NAME)
    abs_toml = str(sample_files / TOML_NAME)
    res = run_line(
        [
            "check-jsonschema",
            "--shared-diagnostics",
            "--schemafile",
            str(sample_files / "schema.json"),
            abs_yaml,
            abs_toml,
        ]
    )
    assert res.exit_code == 1
    assert str(sample_files) not in res.stdout
    assert YAML_NAME in res.stdout
    assert TOML_NAME in res.stdout


def test_local_diagnostics_keep_absolute_paths(run_line, sample_files):
    abs_yaml = str(sample_files / YAML_NAME)
    res = run_line(
        [
            "check-jsonschema",
            "--schemafile",
            str(sample_files / "schema.json"),
            abs_yaml,
        ]
    )
    assert res.exit_code == 1
    assert abs_yaml in res.stdout
