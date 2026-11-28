from __future__ import annotations

import re

import pytest
from virtualenv.config.authorization import OptionAuthorizationError, SourcePolicy
from virtualenv.config.cli.parser import VirtualEnvOptions


def test_cli_source_is_approved_by_default() -> None:
    options = VirtualEnvOptions()
    options.set_src("clear", True, "cli")

    SourcePolicy().require(options, "clear", "clearing an environment")


@pytest.mark.parametrize("source", ["env var", "file", "default"])
def test_configured_sources_need_explicit_approval(source: str) -> None:
    options = VirtualEnvOptions()
    options.set_src("clear", True, source)

    with pytest.raises(OptionAuthorizationError, match=rf"from {re.escape(source)}"):
        SourcePolicy().require(options, "clear", "clearing an environment")


@pytest.mark.parametrize("source", ["env var", "file"])
def test_source_approval_allows_matching_source_only(source: str) -> None:
    options = VirtualEnvOptions()
    options.set_src("download", True, source)
    other = "file" if source == "env var" else "env var"
    options.set_src("symlink_app_data", True, other)

    policy = SourcePolicy(frozenset({source}))
    policy.require(options, "download", "downloading seed packages")
    with pytest.raises(OptionAuthorizationError):
        policy.require(options, "symlink_app_data", "symlinking app data")


def test_error_names_option_value_and_source() -> None:
    options = VirtualEnvOptions()
    options.set_src("clear", True, "file")

    with pytest.raises(OptionAuthorizationError, match="clear = True from file"):
        SourcePolicy().require(options, "clear", "clearing the destination")


def test_disabled_option_does_not_need_approval() -> None:
    options = VirtualEnvOptions()
    options.set_src("download", False, "env var")

    SourcePolicy().require(options, "download", "downloading seed packages")


def test_legacy_options_have_no_policy() -> None:
    assert SourcePolicy.from_options(VirtualEnvOptions()) is None


def test_attach_creates_policy_from_opt_in() -> None:
    options = VirtualEnvOptions()
    options.set_src("require_cli_privileged_options", True, "cli")

    SourcePolicy.attach(options)

    assert isinstance(SourcePolicy.from_options(options), SourcePolicy)


def test_attach_ignores_configured_opt_in() -> None:
    options = VirtualEnvOptions()
    options.set_src("require_cli_privileged_options", True, "env var")

    SourcePolicy.attach(options)

    assert SourcePolicy.from_options(options) is None
