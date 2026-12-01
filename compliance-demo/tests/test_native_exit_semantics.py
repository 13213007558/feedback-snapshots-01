"""The demo patches only live inside its runtime context.

These checks run the real CLI through CliRunner against local files with no
in-memory transport and no cache redirection, asserting the documented exit
semantics remain 0 on success and 1 on any failure.
"""

from __future__ import annotations

import json
import pathlib

from click.testing import CliRunner

from check_jsonschema.cli.main_command import main as cli_main


def _write(path: pathlib.Path, payload: dict) -> pathlib.Path:
    path.write_text(json.dumps(payload))
    return path


def test_native_cli_exit_codes(tmp_path):
    schema = _write(
        tmp_path / "schema.json",
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["name"],
            "properties": {"name": {"type": "string", "minLength": 3}},
        },
    )
    good = _write(tmp_path / "good.json", {"name": "abc"})
    bad = _write(tmp_path / "bad.json", {"name": 12})
    runner = CliRunner()

    passed = runner.invoke(
        cli_main, ["--schemafile", str(schema), str(good)]
    )
    assert passed.exit_code == 0

    failed = runner.invoke(
        cli_main, ["--schemafile", str(schema), str(bad)]
    )
    assert failed.exit_code == 1

    mixed = runner.invoke(
        cli_main,
        ["--schemafile", str(schema), str(good), str(bad)],
    )
    assert mixed.exit_code == 1
