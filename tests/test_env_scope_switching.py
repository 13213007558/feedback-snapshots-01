"""Contract tests for scoped, nestable environment switching.

Task FB-20261202-WORK-57073 acceptance scenario:

* an ops tool reads the two approved plain environments in one process;
* the common switching entry ``Dynaconf.using_env`` gains an optional
  ``scope`` (the approved range), supports nested use, restores the outer
  selection on exit (also after an exception) and preserves the original
  default;
* in two temporary plain environment documents the scenario arranges
  interleaved reads and one deliberate exception;
* the fields actually seen through nested reads must equal the fields
  seen through direct reads of each environment, and after returning to
  the outer level the outer environment must be the active one.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from dynaconf import Dynaconf
from dynaconf import EnvScopeError

REPO_ROOT = Path(__file__).resolve().parents[1]
ACCEPTANCE_SCRIPT = REPO_ROOT / "scripts" / "acceptance_env_scope.py"

PREFIX = "OPS_SCOPE_ACCEPT"
COMPARED_FIELDS = ("WHO", "SERVICE", "ENDPOINT", "REPLICAS", "TAGS")

ORIGINAL_DEFAULT = "DEVELOPMENT"
APPROVED_ENVS = ("ALPHA", "BETA")

# Two temporary plain environment documents. The first document also keeps
# the tool's original default environment (development); the two approved
# environments are alpha (document A) and beta (document B).
ENV_DOCUMENTS: dict[str, dict] = {
    "approved_env_a.json": {
        "development": {
            "WHO": "development-default",
            "SERVICE": "dev-ops",
            "ENDPOINT": "https://default.example",
            "REPLICAS": 1,
            "TAGS": ["baseline"],
            "DEFAULT_ONLY": "default-secret",
        },
        "alpha": {
            "WHO": "alpha",
            "SERVICE": "alpha-ops",
            "ENDPOINT": "https://alpha.example",
            "REPLICAS": 3,
            "TAGS": ["read", "write"],
            "ALPHA_ONLY": "alpha-secret",
        },
    },
    "approved_env_b.json": {
        "beta": {
            "WHO": "beta",
            "SERVICE": "beta-ops",
            "ENDPOINT": "https://beta.example",
            "REPLICAS": 5,
            "TAGS": ["read"],
            "BETA_ONLY": "beta-secret",
        },
    },
}


class PlannedOpsError(RuntimeError):
    """The single arranged exception of the acceptance scenario."""


@pytest.fixture
def env_files(tmp_path: Path) -> list[Path]:
    paths = []
    for name, data in ENV_DOCUMENTS.items():
        path = tmp_path / name
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        paths.append(path)
    return paths


def make_settings(
    env_files: list[Path], env: str = ORIGINAL_DEFAULT
) -> Dynaconf:
    return Dynaconf(
        environments=True,
        env=env,
        settings_files=[str(path) for path in env_files],
        envvar_prefix=PREFIX,
        load_dotenv=False,
    )


def expected_fields(env: str) -> dict:
    section_name = env.lower()
    section = ENV_DOCUMENTS["approved_env_a.json"].get(section_name)
    if section is None:
        section = ENV_DOCUMENTS["approved_env_b.json"][section_name]
    return {field: section[field] for field in COMPARED_FIELDS}


def actual_fields(settings: Dynaconf) -> dict:
    return {field: settings.get(field) for field in COMPARED_FIELDS}


def assert_nested_matches_direct(settings: Dynaconf, env: str, env_files):
    """Nested-read snapshot must equal a direct reader and the raw file."""
    expected = expected_fields(env)

    nested = actual_fields(settings)
    assert nested == expected, f"nested read of {env} mismatches direct data"

    direct = make_settings(env_files, env=env.upper())
    direct_fields = actual_fields(direct)
    assert direct_fields == expected, f"direct reader of {env} mismatches file"
    assert nested == direct_fields, (
        f"nested and direct reads of {env} saw different fields: "
        f"{nested!r} vs {direct_fields!r}"
    )

    only_key = f"{env.upper()}_ONLY"
    section = (
        ENV_DOCUMENTS["approved_env_a.json"].get(env.lower())
        or ENV_DOCUMENTS["approved_env_b.json"][env.lower()]
    )
    assert settings.get(only_key) == section[only_key]
    assert direct.get(only_key) == section[only_key]

    # Independent ground truth: parse the temporary file straight from disk.
    for path in env_files:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if env.lower() in raw:
            raw_section = raw[env.lower()]
            assert {k: raw_section[k] for k in COMPARED_FIELDS} == expected


def test_two_temporary_environments_have_independent_direct_views(env_files):
    for env in ("development", "alpha", "beta"):
        direct = make_settings(env_files, env=env.upper())
        assert direct.current_env == env.upper()
        assert actual_fields(direct) == expected_fields(env)


def test_acceptance_interleaved_reads_one_exception_and_restoration(env_files):
    settings = make_settings(env_files)

    # Starting point: the process is on the original default environment.
    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []
    assert actual_fields(settings) == expected_fields("development")

    trace: list[tuple[str, str, str]] = []

    # Outer switch carries the optional approved range covering both envs.
    with settings.using_env("ALPHA", scope=APPROVED_ENVS):
        trace.append(("outer-enter", settings.current_env, settings.WHO))
        assert settings.current_env == "ALPHA"
        assert settings.loaded_envs == ["ALPHA"]
        assert settings.__core__.config.env_scope_stack == [
            frozenset({"ALPHA", "BETA"})
        ]
        assert_nested_matches_direct(settings, "alpha", env_files)
        assert settings.get("ALPHA_ONLY") == "alpha-secret"
        # Selected-env isolation: the other approved env's unique field
        # must not leak into the nested view.
        assert settings.get("BETA_ONLY") is None

        # Interleaved read of the second approved environment via nesting.
        try:
            with settings.using_env("BETA"):
                trace.append(
                    ("inner-enter", settings.current_env, settings.WHO)
                )
                assert settings.current_env == "BETA"
                assert settings.loaded_envs == ["ALPHA", "BETA"]
                assert_nested_matches_direct(settings, "beta", env_files)
                assert settings.get("BETA_ONLY") == "beta-secret"
                assert settings.get("ALPHA_ONLY") is None
                # The single arranged exception, raised inside the nested
                # operation, must trigger scope restoration.
                raise PlannedOpsError(
                    "arranged failure during interleaved read"
                )
        except PlannedOpsError as exc:
            trace.append(("exception", "BETA", str(exc)))

        # Back on the outer layer after the exception: outer selection and
        # its fields are restored and still match the direct alpha read.
        trace.append(("outer-resume", settings.current_env, settings.WHO))
        assert settings.current_env == "ALPHA"
        assert settings.loaded_envs == ["ALPHA"]
        assert settings.__core__.config.env_scope_stack == [
            frozenset({"ALPHA", "BETA"})
        ]
        assert_nested_matches_direct(settings, "alpha", env_files)
        assert settings.get("ALPHA_ONLY") == "alpha-secret"
        assert settings.get("BETA_ONLY") is None

    # Exiting the outermost switch restores the original default and every
    # stack/scope layer is cleared.
    trace.append(("after-outer", settings.current_env, settings.WHO))
    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []
    assert settings.__core__.config.env_scope_stack == []
    assert actual_fields(settings) == expected_fields("development")
    assert settings.get("DEFAULT_ONLY") == "default-secret"
    assert settings.get("ALPHA_ONLY") is None
    assert settings.get("BETA_ONLY") is None

    assert [(phase, env_name) for phase, env_name, _who in trace] == [
        ("outer-enter", "ALPHA"),
        ("inner-enter", "BETA"),
        ("exception", "BETA"),
        ("outer-resume", "ALPHA"),
        ("after-outer", "DEVELOPMENT"),
    ]
    assert [who for _phase, _env, who in trace] == [
        "alpha",
        "beta",
        "arranged failure during interleaved read",
        "alpha",
        "development-default",
    ]


def test_exception_propagating_through_nesting_still_restores_default(
    env_files,
):
    settings = make_settings(env_files)

    with pytest.raises(PlannedOpsError):
        with settings.using_env("ALPHA", scope=APPROVED_ENVS):
            with settings.using_env("BETA"):
                raise PlannedOpsError("propagating failure")

    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []
    assert settings.__core__.config.env_scope_stack == []
    assert actual_fields(settings) == expected_fields("development")


def test_nested_switch_to_original_default_restores_outer_selection(env_files):
    settings = make_settings(env_files)

    with settings.using_env("ALPHA"):
        assert settings.current_env == "ALPHA"
        assert settings.WHO == "alpha"
        with settings.using_env("DEVELOPMENT"):
            assert settings.current_env == "DEVELOPMENT"
            assert settings.WHO == "development-default"
        # Old implementation duplicated the stack and stayed on the inner
        # env here; the stack scope must restore the outer choice.
        assert settings.current_env == "ALPHA"
        assert settings.loaded_envs == ["ALPHA"]
        assert settings.WHO == "alpha"

    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []
    assert settings.WHO == "development-default"


@pytest.mark.parametrize(
    "scope,target",
    [
        (["ALPHA", "BETA"], "ALPHA"),
        (("ALPHA", "BETA"), "BETA"),
        ("ALPHA", "ALPHA"),
        (frozenset({"BETA", "ALPHA"}), "BETA"),
    ],
)
def test_scope_accepts_environments_inside_approved_range(
    env_files, scope, target
):
    settings = make_settings(env_files)
    with settings.using_env(target, scope=scope):
        assert settings.current_env == target
        assert actual_fields(settings) == expected_fields(target.lower())
    assert settings.current_env == ORIGINAL_DEFAULT


def test_scope_denies_environment_outside_approved_range_and_keeps_state(
    env_files,
):
    settings = make_settings(env_files)

    with pytest.raises(EnvScopeError):
        with settings.using_env("GAMMA", scope=APPROVED_ENVS):
            pass

    # The rejected switch must not mutate the active selection or data.
    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []
    assert settings.__core__.config.env_scope_stack == []
    assert settings.WHO == "development-default"

    # The error is usable as both a permission denial and a value error.
    assert issubclass(EnvScopeError, PermissionError)
    assert issubclass(EnvScopeError, ValueError)
    with pytest.raises(PermissionError):
        with settings.using_env("GAMMA", scope=["ALPHA"]):
            pass
    with pytest.raises(ValueError):
        with settings.using_env("GAMMA", scope=["ALPHA"]):
            pass


def test_scope_denied_nested_switch_keeps_outer_scope(env_files):
    settings = make_settings(env_files)

    with settings.using_env("ALPHA", scope=APPROVED_ENVS):
        with pytest.raises(EnvScopeError):
            with settings.using_env("GAMMA"):
                pass
        assert settings.current_env == "ALPHA"
        assert settings.loaded_envs == ["ALPHA"]
        assert settings.WHO == "alpha"

    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.loaded_envs == []


def test_nested_scope_converges_by_intersection(env_files):
    settings = make_settings(env_files)

    with settings.using_env("ALPHA", scope=["ALPHA", "BETA"]):
        with settings.using_env("BETA", scope="BETA"):
            assert settings.current_env == "BETA"
            # The inner scope narrowed the range to {BETA}; ALPHA is now
            # outside the effective scope.
            with pytest.raises(EnvScopeError):
                with settings.using_env("ALPHA"):
                    pass
        # Leaving the narrowed layer restores the outer range/selection.
        assert settings.current_env == "ALPHA"
        with settings.using_env("BETA"):
            assert settings.current_env == "BETA"

    assert settings.current_env == ORIGINAL_DEFAULT
    assert settings.__core__.config.env_scope_stack == []


def test_allowed_envs_alias_and_invalid_scope_values(env_files):
    settings = make_settings(env_files)

    with settings.using_env("BETA", allowed_envs=["ALPHA", "BETA"]):
        assert settings.current_env == "BETA"
    assert settings.current_env == ORIGINAL_DEFAULT

    with pytest.raises(ValueError):
        with settings.using_env("ALPHA", scope=[]):
            pass
    with pytest.raises(ValueError):
        with settings.using_env("ALPHA", scope=["", "BETA"]):
            pass
    with pytest.raises(TypeError):
        with settings.using_env("ALPHA", scope=123):
            pass
    with pytest.raises(ValueError):
        with settings.using_env("bad env name"):
            pass


def test_using_env_without_scope_keeps_ordinary_restoration(tmp_path: Path):
    config_file = tmp_path / "settings.json"
    config_file.write_text(
        json.dumps(
            {
                "production": {"HOST": "prodserver.com"},
                "development": {"HOST": "devserver.com"},
            }
        ),
        encoding="utf-8",
    )
    settings = Dynaconf(
        environments=True,
        env="PRODUCTION",
        settings_files=[str(config_file)],
        envvar_prefix="OPS_SCOPE_COMPAT",
        load_dotenv=False,
    )

    assert settings.HOST == "prodserver.com"
    with settings.using_env("DEVELOPMENT", filename=str(config_file)):
        assert settings.HOST == "devserver.com"
        assert settings.current_env == "DEVELOPMENT"
    assert settings.HOST == "prodserver.com"
    assert settings.current_env == "PRODUCTION"
    assert settings.loaded_envs == []


def test_acceptance_script_runs_end_to_end():
    result = subprocess.run(
        [sys.executable, str(ACCEPTANCE_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "ACCEPTANCE RESULT: PASS" in result.stdout
    assert "direct read" in result.stdout
    assert "nested read" in result.stdout
