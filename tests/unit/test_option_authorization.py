from __future__ import annotations

import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Final

import pytest
from virtualenv.config.authorization import OptionAuthorizationError
from virtualenv.run import cli_run

if TYPE_CHECKING:
    from pytest_mock import MockerFixture


@pytest.mark.parametrize(
    ("config_line", "env_var", "action"),
    [
        pytest.param(
            "system_site_packages = true",
            "VIRTUALENV_SYSTEM_SITE_PACKAGES",
            "exposing system site-packages",
            id="system-site",
        ),
        pytest.param(
            "download = true",
            "VIRTUALENV_DOWNLOAD",
            "downloading seed packages",
            id="download",
        ),
    ],
)
@pytest.mark.parametrize(
    ("source", "configured"),
    [
        pytest.param("env var", False, id="env-var"),
        pytest.param("file", True, id="config-file"),
    ],
)
def test_same_boolean_value_requires_cli_when_policy_is_enabled(
    tmp_path: Path,
    mocker: MockerFixture,
    config_line: str,
    env_var: str,
    action: str,
    source: str,
    configured: bool,
) -> None:
    run_creator = mocker.patch("virtualenv.run.session.Session._create", autospec=True)
    env, args = configured_plan(tmp_path, config_line, env_var, configured)

    with pytest.raises(OptionAuthorizationError, match=rf"from {re.escape(source)}") as exc_info:
        cli_run(
            [
                "--require-cli-privileged-options",
                *args,
                str(tmp_path / "denied"),
                "--no-seed",
            ],
            env=env,
            setup_logging=False,
        )

    run_creator.assert_not_called()
    assert action in str(exc_info.value)


def test_cli_approval_allows_same_boolean_value(tmp_path: Path) -> None:
    env, args = configured_plan(
        tmp_path,
        "system_site_packages = true",
        "VIRTUALENV_SYSTEM_SITE_PACKAGES",
        False,
    )
    session = cli_run(
        [
            "--require-cli-privileged-options",
            *args,
            "--system-site-packages",
            str(tmp_path / "allowed"),
            "--no-seed",
        ],
        env=env,
        setup_logging=False,
    )

    assert (session.creator.enable_system_site_package, session.creator.dest.exists()) == (True, True)


def test_default_creation_capability_remains_available(tmp_path: Path) -> None:
    session = cli_run(
        ["--require-cli-privileged-options", str(tmp_path / "default"), "--no-seed"],
        env={key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")},
        setup_logging=False,
    )

    assert session.creator.dest.is_dir()


def test_configured_venv_redirect_requires_cli_approval(tmp_path: Path, mocker: MockerFixture) -> None:
    run_creator = mocker.patch("virtualenv.run.session.Session._create", autospec=True)
    project: Final[Path] = tmp_path / "project"
    project.mkdir()
    (project / "pyproject.toml").write_text("[project]\nname = example\n", encoding="utf-8")
    config: Final[Path] = tmp_path / "virtualenv.ini"
    config.write_text("[virtualenv]\nvenv_redirect = true\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")}
    env["VIRTUALENV_CONFIG_FILE"] = str(config)

    with pytest.raises(OptionAuthorizationError, match="writing a .venv redirect.*from file"):
        cli_run(
            ["--require-cli-privileged-options", str(project / "venv"), "--no-seed"], env=env, setup_logging=False
        )

    run_creator.assert_not_called()
    assert not (project / ".venv").exists()


def test_legacy_calls_keep_config_priority_without_source_gate(tmp_path: Path) -> None:
    config: Final[Path] = tmp_path / "virtualenv.ini"
    config.write_text("[virtualenv]\nsystem_site_packages = true\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")}
    env["VIRTUALENV_CONFIG_FILE"] = str(config)

    session = cli_run([str(tmp_path / "legacy"), "--no-seed"], env=env, setup_logging=False)

    assert (session.creator.enable_system_site_package, session.creator.dest.exists()) == (True, True)


@pytest.mark.parametrize(
    ("configured", "source"),
    [
        pytest.param(False, "env var", id="env-var"),
        pytest.param(True, "file", id="config-file"),
    ],
)
def test_dynamic_seed_option_uses_same_source_gate(
    tmp_path: Path, mocker: MockerFixture, configured: bool, source: str
) -> None:
    run_creator = mocker.patch("virtualenv.run.session.Session._create", autospec=True)
    env, args = configured_plan(
        tmp_path, "symlink_app_data = true", "VIRTUALENV_SYMLINK_APP_DATA", configured
    )

    with pytest.raises(
        OptionAuthorizationError,
        match=rf"symlinking seed packages.*from {re.escape(source)}",
    ):
        cli_run(
            ["--require-cli-privileged-options", *args, str(tmp_path / "denied")],
            env=env,
            setup_logging=False,
        )

    run_creator.assert_not_called()


def test_configured_app_data_reset_is_refused_before_disk_action(
    tmp_path: Path, mocker: MockerFixture
) -> None:
    cache: Final[Path] = tmp_path / "cache"
    cache.mkdir()
    marker: Final[Path] = cache / "keep"
    marker.write_text("keep", encoding="utf-8")
    reset = mocker.patch("virtualenv.app_data.via_disk_folder.AppDataDiskFolder.reset", autospec=True)
    config: Final[Path] = tmp_path / "virtualenv.ini"
    config.write_text("[virtualenv]\nreset_app_data = true\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")}
    env["VIRTUALENV_CONFIG_FILE"] = str(config)

    with pytest.raises(OptionAuthorizationError, match="resetting app data.*from file"):
        cli_run(
            ["--require-cli-privileged-options", str(tmp_path / "env"), "--no-seed"],
            env=env,
            setup_logging=False,
        )

    reset.assert_not_called()
    assert marker.read_text(encoding="utf-8") == "keep"


def test_cli_app_data_reset_is_allowed_with_policy(tmp_path: Path) -> None:
    cache: Final[Path] = tmp_path / "cache"
    cache.mkdir()
    marker: Final[Path] = cache / "keep"
    marker.write_text("keep", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")}

    cli_run(
        [
            "--require-cli-privileged-options",
            "--app-data",
            str(cache),
            "--reset-app-data",
            str(tmp_path / "env"),
            "--no-seed",
        ],
        env=env,
        setup_logging=False,
    )

    assert not marker.exists()


def configured_plan(
    tmp_path: Path, config_line: str, env_var: str, configured: bool
) -> tuple[dict[str, str], list[str]]:
    config: Final[Path] = tmp_path / "virtualenv.ini"
    config.write_text(f"[virtualenv]\n{config_line}\n", encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if not key.startswith("VIRTUALENV_")}
    env["VIRTUALENV_CONFIG_FILE"] = str(config)
    args: list[str] = []
    if not configured:
        config.write_text("[virtualenv]\n", encoding="utf-8")
        env[env_var] = "true"
    return env, args
