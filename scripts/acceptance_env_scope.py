#!/usr/bin/env python3
"""Acceptance scenario for scoped, nestable environment switching.

Implements the verification described in task FB-20261202-WORK-57073:

1. Two temporary plain environment documents (JSON) define the two approved
   environments (alpha, beta); the first document also defines the tool's
   original default (development).
2. One long-lived ``Dynaconf`` process reads both approved environments;
   the common switching entry ``using_env`` is given an optional ``scope``
   (the approved range) and used in nested form with interleaved reads.
3. One deliberate exception is raised inside the nested read; the scope must
   recover and restore the outer selection.
4. Fields seen through nested reads are compared against direct reads of
   each environment (independent ``Dynaconf`` instances and raw JSON).
5. After returning to the outer layer and after leaving the outermost
   switch, the active environment is reported and asserted.

Run:  .venv/bin/python scripts/acceptance_env_scope.py
Exit code 0 means every acceptance check passed.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from dynaconf import Dynaconf  # noqa: E402
from dynaconf import EnvScopeError  # noqa: E402

COMPARED_FIELDS = ("WHO", "SERVICE", "ENDPOINT", "REPLICAS", "TAGS")
PREFIX = "OPS_SCOPE_ACCEPT"
ORIGINAL_DEFAULT = "DEVELOPMENT"
APPROVED_ENVS = ("ALPHA", "BETA")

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
    """The single arranged exception in the interleaved-read scenario."""


class AcceptanceFailure(AssertionError):
    pass


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AcceptanceFailure(message)
    print(f"  [PASS] {message}")


def write_temp_environments(workdir: Path) -> list[Path]:
    paths = []
    for name, data in ENV_DOCUMENTS.items():
        path = workdir / name
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        paths.append(path)
    return paths


def make_settings(paths: list[Path], env: str = ORIGINAL_DEFAULT) -> Dynaconf:
    return Dynaconf(
        environments=True,
        env=env,
        settings_files=[str(path) for path in paths],
        envvar_prefix=PREFIX,
        load_dotenv=False,
    )


def fields_of(settings: Dynaconf) -> dict:
    return {field: settings.get(field) for field in COMPARED_FIELDS}


def expected_fields(env: str) -> dict:
    section = ENV_DOCUMENTS["approved_env_a.json"].get(env.lower())
    if section is None:
        section = ENV_DOCUMENTS["approved_env_b.json"][env.lower()]
    return {field: section[field] for field in COMPARED_FIELDS}


def direct_read(paths: list[Path], env: str) -> tuple[dict, object]:
    """Independent direct read of one temporary environment."""
    reader = make_settings(paths, env=env.upper())
    only_key = f"{env.upper()}_ONLY"
    return fields_of(reader), reader.get(only_key)


def compare_nested_with_direct(
    label: str, settings: Dynaconf, env: str, paths: list[Path]
) -> dict:
    expected = expected_fields(env)
    nested = fields_of(settings)
    direct, direct_only = direct_read(paths, env)

    print(f"  [direct read] {env}: {json.dumps(direct, ensure_ascii=False, default=str)}")
    print(f"  [nested read] {env}: {json.dumps(nested, ensure_ascii=False, default=str)}")

    check(nested == expected, f"{label}: nested fields of {env} match the temp file")
    check(direct == expected, f"{label}: direct reader fields of {env} match the file")
    check(nested == direct, f"{label}: nested and direct reads of {env} see identical fields")

    section = (
        ENV_DOCUMENTS["approved_env_a.json"].get(env.lower())
        or ENV_DOCUMENTS["approved_env_b.json"][env.lower()]
    )
    only_key = f"{env.upper()}_ONLY"
    check(settings.get(only_key) == section[only_key], f"{label}: nested {only_key} matches")
    check(direct_only == section[only_key], f"{label}: direct {only_key} matches")
    return nested


def run_scope_guard(settings: Dynaconf) -> None:
    print("[scope guard] optional approved range")
    try:
        with settings.using_env("GAMMA", scope=APPROVED_ENVS):
            raise AcceptanceFailure("out-of-scope switch was allowed")
    except EnvScopeError as exc:
        print(f"  [PASS] out-of-scope GAMMA rejected with EnvScopeError: {exc}")

    check(settings.current_env == ORIGINAL_DEFAULT, "scope rejection leaves default env active")
    check(settings.loaded_envs == [], "scope rejection leaves env stack empty")

    with settings.using_env("ALPHA", scope=APPROVED_ENVS):
        try:
            with settings.using_env("GAMMA"):
                raise AcceptanceFailure("nested out-of-scope switch was allowed")
        except EnvScopeError:
            print("  [PASS] nested out-of-scope switch rejected; outer scope retained")
        check(settings.current_env == "ALPHA", "after denied nested switch the outer ALPHA is active")


def main() -> int:
    tmp_root = os.environ.get("TMPDIR") or tempfile.gettempdir()
    workdir = Path(tempfile.mkdtemp(prefix="dynaconf-env-scope-", dir=tmp_root))
    print(f"[setup] two temporary plain environments in {workdir}")
    paths = write_temp_environments(workdir)
    for path in paths:
        print(f"  [file] {path}")

    settings = make_settings(paths)
    print(f"[start] process default env = {settings.current_env}")
    check(settings.current_env == ORIGINAL_DEFAULT, "original default environment is DEVELOPMENT")
    check(fields_of(settings) == expected_fields("development"), "initial default fields read correctly")

    print("[scenario] interleaved nested reads with one arranged exception")
    with settings.using_env("ALPHA", scope=APPROVED_ENVS):
        print(f"[outer] entered ALPHA via scoped switch; current_env={settings.current_env}")
        check(settings.current_env == "ALPHA", "outer selection is ALPHA")
        compare_nested_with_direct("outer", settings, "alpha", paths)
        check(settings.get("BETA_ONLY") is None, "ALPHA view does not leak BETA-only field")

        try:
            with settings.using_env("BETA"):
                print(f"[inner] entered BETA nested; current_env={settings.current_env}")
                check(settings.current_env == "BETA", "inner selection is BETA")
                compare_nested_with_direct("inner", settings, "beta", paths)
                check(settings.get("ALPHA_ONLY") is None, "BETA view does not leak ALPHA-only field")
                raise PlannedOpsError("the one arranged exception")
        except PlannedOpsError as exc:
            print(f"[exception] caught planned failure inside nested read: {exc}")

        print(f"[recovery] back in outer block; current_env={settings.current_env}")
        check(settings.current_env == "ALPHA", "returning from the exception restores outer ALPHA")
        check(settings.loaded_envs == ["ALPHA"], "env stack is exactly the outer layer")
        compare_nested_with_direct("outer-resume", settings, "alpha", paths)

    print(f"[restore] after outermost exit current_env={settings.current_env}")
    check(settings.current_env == ORIGINAL_DEFAULT, "outer exit restores the original default DEVELOPMENT")
    check(settings.loaded_envs == [], "env stack returns to empty")
    check(settings.__core__.config.env_scope_stack == [], "scope stack returns to empty")
    check(fields_of(settings) == expected_fields("development"), "restored default fields match direct read")
    check(settings.get("DEFAULT_ONLY") == "default-secret", "original default-only field is readable again")
    check(settings.get("ALPHA_ONLY") is None, "ALPHA-only field is gone after restoring default")
    check(settings.get("BETA_ONLY") is None, "BETA-only field is gone after restoring default")

    run_scope_guard(settings)

    print("\nACCEPTANCE RESULT: PASS")
    print("Compared direct reads vs nested reads for development/alpha/beta;")
    print("interleaved reads stayed field-identical, the exception recovered")
    print("to the outer ALPHA, and exit restored the original DEVELOPMENT default.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AcceptanceFailure as exc:
        print(f"\nACCEPTANCE RESULT: FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
