"""
Tests for the optional `update_pre_review` hook.

Scenario: a single long-running (background) process where governance
options may only be loaded from an approved local config file, while
normal settings may also be changed through environment variables.
"""

from __future__ import annotations

import pytest

from dynaconf import Dynaconf
from dynaconf.loaders.base import SourceMetadata
from dynaconf.utils.inspect import get_history
from dynaconf.validator import ValidationError

GOVERNANCE_KEYS = frozenset({"GOVERNANCE_MODE"})


def governance_policy(approved_file):
    """Pre-review allowing governance options only from the approved file."""
    approved = str(approved_file)

    def pre_review(key, value, source_metadata):
        if key in GOVERNANCE_KEYS:
            return (
                source_metadata.loader == "toml"
                and source_metadata.identifier == approved
            )
        return True

    return pre_review


def test_final_value_and_source_credentials(tmp_path, monkeypatch):
    """Two small files + isolated env mapping define the same setting."""
    approved = tmp_path / "approved.toml"
    override = tmp_path / "override.toml"
    approved.write_text(
        'service_name = "from-approved"\ngovernance_mode = "stable"\n'
    )
    override.write_text('service_name = "from-override"\n')
    monkeypatch.setenv("BACKGROUND_SERVICE_NAME", "from-env")

    settings = Dynaconf(
        settings_file=[str(approved), str(override)],
        envvar_prefix="BACKGROUND",
        update_pre_review=governance_policy(approved),
    )

    # the isolated env mapping wins for the normal setting
    assert settings.SERVICE_NAME == "from-env"
    # governance option comes from the approved local config
    assert settings.GOVERNANCE_MODE == "stable"

    # source credentials for the normal setting, in load order
    history = get_history(settings, key="SERVICE_NAME")
    credentials = [(entry["loader"], entry["identifier"]) for entry in history]
    assert credentials == [
        ("toml", str(approved)),
        ("toml", str(override)),
        ("env_global", "BACKGROUND"),
    ]

    # source credentials for the governance option
    governance = get_history(settings, key="GOVERNANCE_MODE")
    assert [(entry["loader"], entry["identifier"]) for entry in governance] == [
        ("toml", str(approved))
    ]


def test_env_cannot_override_governance_at_load(tmp_path, monkeypatch):
    approved = tmp_path / "approved.toml"
    approved.write_text(
        'governance_mode = "stable"\nservice_name = "from-approved"\n'
    )
    monkeypatch.setenv("BACKGROUND_GOVERNANCE_MODE", "rogue")
    monkeypatch.setenv("BACKGROUND_SERVICE_NAME", "from-env")

    settings = Dynaconf(
        settings_file=str(approved),
        envvar_prefix="BACKGROUND",
        update_pre_review=governance_policy(approved),
    )

    # governance option ignores the unapproved env source
    assert settings.GOVERNANCE_MODE == "stable"
    # normal setting follows the environment
    assert settings.SERVICE_NAME == "from-env"


def test_rejected_update_keeps_previous_version(tmp_path):
    approved = tmp_path / "approved.toml"
    approved.write_text(
        'governance_mode = "stable"\nservice_name = "from-approved"\n'
    )
    settings = Dynaconf(
        settings_file=str(approved),
        envvar_prefix="BACKGROUND",
        update_pre_review=governance_policy(approved),
    )
    assert settings.GOVERNANCE_MODE == "stable"

    # non-compliant single update is rejected
    with pytest.raises(ValidationError, match="update_pre_review"):
        settings.set(
            "governance_mode",
            "rogue",
            loader_identifier=SourceMetadata(
                "env_global", "BACKGROUND", "global"
            ),
        )

    # the process still reads the previous version
    assert settings.GOVERNANCE_MODE == "stable"
    # and the rest of the existing config remains readable
    assert settings.SERVICE_NAME == "from-approved"

    # non-compliant bulk update skips the rejected key, applies the rest
    settings.update(
        {"governance_mode": "rogue", "service_name": "from-update"},
        loader_identifier=SourceMetadata("env_global", "BACKGROUND", "global"),
    )
    assert settings.GOVERNANCE_MODE == "stable"
    assert settings.SERVICE_NAME == "from-update"

    # compliant update from the approved local config is accepted
    settings.set(
        "governance_mode",
        "hardened",
        loader_identifier=SourceMetadata("toml", str(approved), "default"),
    )
    assert settings.GOVERNANCE_MODE == "hardened"
