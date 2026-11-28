from __future__ import annotations

import logging
import os
import sys
from contextlib import contextmanager
from typing import TYPE_CHECKING, Final, Protocol

import pytest

from virtualenv.config.cli.parser import ExtendAction, VirtualEnvConfigParser, VirtualEnvOptions
from virtualenv.config.ini import IniConfig
from virtualenv.run import session_via_cli

if TYPE_CHECKING:
    from argparse import Namespace
    from collections.abc import Callable, Generator
    from contextlib import AbstractContextManager
    from pathlib import Path

    from virtualenv.run.session import Session

    class _Run(Protocol):
        def __call__(self, *args: str) -> Namespace: ...

    _GenParser = Callable[[], AbstractContextManager[tuple[VirtualEnvConfigParser, _Run]]]


@pytest.fixture
def gen_parser_no_conf_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> _GenParser:
    for key in {key for key in os.environ if key.startswith("VIRTUALENV_")}:
        monkeypatch.delenv(key)
    monkeypatch.setenv(IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR, str(tmp_path / "missing"))

    @contextmanager
    def build() -> Generator[tuple[VirtualEnvConfigParser, _Run]]:
        parser: Final[VirtualEnvConfigParser] = VirtualEnvConfigParser()

        def run(*args: str) -> Namespace:
            return parser.parse_args(args=args)

        try:
            yield parser, run
        finally:
            parser.enable_help()

    return build


def test_flag(gen_parser_no_conf_env) -> None:
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--clear", dest="clear", action="store_true", help="it", default=False)
    result = run()
    assert result.clear is False
    result = run("--clear")
    assert result.clear is True


def test_extend_action_resets_between_parses(gen_parser_no_conf_env) -> None:
    with gen_parser_no_conf_env() as (parser, run):
        action = parser.add_argument("--paths", action=ExtendAction, type=str, nargs="+", default=["configured"])

    args = ("--paths", "first", "second", "--paths", "third")
    for _ in range(2):
        result = run(*args)
        assert result.paths == ["first", "second", "third"]
        assert result.get_source("paths") == "cli"
    assert run("--paths", "replacement").paths == ["replacement"]

    result = run()
    assert result.paths == ["configured"]
    assert result.get_source("paths") == "default"
    assert action.default == ["configured"]


def test_extend_action_resets_between_parses_from_env_var(gen_parser_no_conf_env, monkeypatch) -> None:
    monkeypatch.setenv("VIRTUALENV_PATHS", "configured")
    with gen_parser_no_conf_env() as (parser, run):
        action = parser.add_argument("--paths", action=ExtendAction, type=str, nargs="+", default=[])

    args = ("--paths", "first", "second", "--paths", "third")
    for _ in range(2):
        result = run(*args)
        assert result.paths == ["first", "second", "third"]
        assert result.get_source("paths") == "cli"
    assert run("--paths", "replacement").paths == ["replacement"]

    result = run()
    assert result.paths == ["configured"]
    assert result.get_source("paths") == "env var"
    assert action.default == ["configured"]


def test_accumulating_actions_reset_between_parses(
    gen_parser_no_conf_env: _GenParser, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIRTUALENV_SPEC", "configured")
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("-v", dest="verbose", action="count", default=2)
        parser.add_argument("--spec", action="append", type=str, default=[])

    for _ in range(3):
        result = run("-v", "-v", "--spec", "first")
        assert (result.verbose, result.spec) == (4, ["configured", "first"])

    result = run()
    assert (result.verbose, result.get_source("verbose"), result.spec, result.get_source("spec")) == (
        2,
        "default",
        ["configured"],
        "env var",
    )


@pytest.mark.usefixtures("gen_parser_no_conf_env")
def test_session_counts_cli_options_once(tmp_path: Path) -> None:
    options: Final[VirtualEnvOptions] = VirtualEnvOptions()
    session: Final[Session] = session_via_cli(
        ["-v", "--try-first-with", "missing", "-p", sys.executable, str(tmp_path / "venv")],
        options=options,
        setup_logging=False,
    )
    assert (session.verbosity, options.python, options.try_first_with) == (3, [sys.executable], ["missing"])


def test_reset_app_data_does_not_conflict_clear() -> None:
    options = VirtualEnvOptions()
    session_via_cli(["--clear", "venv"], options=options)
    assert options.clear is True
    assert options.reset_app_data is False


def test_builtin_discovery_class_preferred(mocker) -> None:
    mocker.patch(
        "virtualenv.run.plugin.discovery._get_default_discovery",
        return_value=["pluginA", "pluginX", "builtin", "Aplugin", "Xplugin"],
        autospec=True,
    )

    options = VirtualEnvOptions()
    session_via_cli(["venv"], options=options)
    assert options.discovery == "builtin"


def test_approved_sources_ignore_env_var(gen_parser_no_conf_env, monkeypatch, caplog) -> None:
    monkeypatch.setenv("VIRTUALENV_WIPE", "true")
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False, approved_sources=("cli",))

    with caplog.at_level(logging.WARNING, logger="virtualenv.config.cli.parser"):
        result = run()
    assert result.wipe is False
    assert result.get_source("wipe") == "default"
    assert "ignoring wipe value True from env var VIRTUALENV_WIPE" in caplog.text

    result = run("--wipe")
    assert result.wipe is True
    assert result.get_source("wipe") == "cli"


def test_approved_sources_ignore_config_file(gen_parser_no_conf_env, monkeypatch, tmp_path, caplog) -> None:
    config_file = tmp_path / "virtualenv.ini"
    config_file.write_text("[virtualenv]\nwipe = true\n", encoding="utf-8")
    monkeypatch.setenv(IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR, str(config_file))
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False, approved_sources=("cli",))

    with caplog.at_level(logging.WARNING, logger="virtualenv.config.cli.parser"):
        result = run()
    assert result.wipe is False
    assert result.get_source("wipe") == "default"
    assert "ignoring wipe value True from file" in caplog.text


def test_approved_sources_env_var_preferred_over_file(gen_parser_no_conf_env, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIRTUALENV_WIPE", "true")
    config_file = tmp_path / "virtualenv.ini"
    config_file.write_text("[virtualenv]\nwipe = false\n", encoding="utf-8")
    monkeypatch.setenv(IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR, str(config_file))
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False, approved_sources=("cli", "env var"))

    result = run()
    assert result.wipe is True
    assert result.get_source("wipe") == "env var"


def test_approved_sources_fall_through_to_approved_source(gen_parser_no_conf_env, monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("VIRTUALENV_WIPE", "true")
    config_file = tmp_path / "virtualenv.ini"
    config_file.write_text("[virtualenv]\nwipe = true\n", encoding="utf-8")
    monkeypatch.setenv(IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR, str(config_file))
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False, approved_sources=("cli", "file"))

    result = run()
    assert result.wipe is True
    assert result.get_source("wipe") == "file"


def test_approved_sources_on_argument_group(gen_parser_no_conf_env, monkeypatch) -> None:
    monkeypatch.setenv("VIRTUALENV_WIPE", "true")
    with gen_parser_no_conf_env() as (parser, run):
        group = parser.add_argument_group(title="component")
        group.add_argument("--wipe", action="store_true", default=False, approved_sources=("cli",))

    result = run()
    assert result.wipe is False
    assert result.get_source("wipe") == "default"
    result = run("--wipe")
    assert result.wipe is True
    assert result.get_source("wipe") == "cli"


def test_approved_sources_reject_cli(gen_parser_no_conf_env, caplog) -> None:
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False, approved_sources=("env var",))

    with caplog.at_level(logging.WARNING, logger="virtualenv.config.cli.parser"):
        result = run("--wipe")
    assert result.wipe is False
    assert result.get_source("wipe") == "default"
    assert "ignoring command line value for wipe" in caplog.text


def test_approved_sources_unknown_source(gen_parser_no_conf_env) -> None:
    with (
        pytest.raises(ValueError, match="unknown approved sources: nowhere"),
        gen_parser_no_conf_env() as (parser, _run),
    ):
        parser.add_argument("--wipe", approved_sources=("nowhere",))


def test_unmarked_option_keeps_env_var_default(gen_parser_no_conf_env, monkeypatch) -> None:
    monkeypatch.setenv("VIRTUALENV_WIPE", "true")
    with gen_parser_no_conf_env() as (parser, run):
        parser.add_argument("--wipe", action="store_true", default=False)

    result = run()
    assert result.wipe is True
    assert result.get_source("wipe") == "env var"


def _env_without_virtualenv(**extra: str) -> dict[str, str]:
    return {**{k: v for k, v in os.environ.items() if not k.startswith("VIRTUALENV_")}, **extra}


def test_clear_plan_depends_on_value_source(tmp_path: Path) -> None:
    # the same creation plan requested from an inherited environment variable and from the command line
    env = _env_without_virtualenv(
        VIRTUALENV_CLEAR="true",
        **{IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR: str(tmp_path / "missing.ini")},
    )

    env_options = VirtualEnvOptions()
    env_session = session_via_cli([str(tmp_path / "venv")], options=env_options, env=env, setup_logging=False)
    assert env_options.clear is False
    assert env_options.get_source("clear") == "default"
    assert env_session.creator.clear is False

    cli_options = VirtualEnvOptions()
    cli_session = session_via_cli(
        ["--clear", str(tmp_path / "venv")], options=cli_options, env=env, setup_logging=False
    )
    assert cli_options.clear is True
    assert cli_options.get_source("clear") == "cli"
    assert cli_session.creator.clear is True


def test_reset_app_data_plan_depends_on_value_source(tmp_path: Path, mocker) -> None:
    delete = mocker.patch("virtualenv.app_data.via_disk_folder.safe_delete", autospec=True)
    env = _env_without_virtualenv(
        VIRTUALENV_RESET_APP_DATA="true",
        VIRTUALENV_OVERRIDE_APP_DATA=str(tmp_path / "app-data"),
        **{IniConfig.VIRTUALENV_CONFIG_FILE_ENV_VAR: str(tmp_path / "missing.ini")},
    )

    env_options = VirtualEnvOptions()
    session_via_cli([str(tmp_path / "venv")], options=env_options, env=env, setup_logging=False)
    assert env_options.reset_app_data is False
    assert env_options.get_source("reset_app_data") == "default"
    delete.assert_not_called()

    cli_options = VirtualEnvOptions()
    session_via_cli(["--reset-app-data", str(tmp_path / "venv")], options=cli_options, env=env, setup_logging=False)
    assert cli_options.reset_app_data is True
    assert cli_options.get_source("reset_app_data") == "cli"
    delete.assert_called_once()
