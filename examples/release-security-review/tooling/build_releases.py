"""Build the three release outputs and their review artifacts.

Each release keeps the ordinary OpenAPI validation log for comparison next
to the human-facing release review, which answers a different question:
not just "is the document structurally valid" but "what is the effective
security of each operation and which signed-off input decides it".
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml
from openapi_spec_validator import validate
from openapi_spec_validator.exceptions import OpenAPIError

from overlay import apply_overlay
from overlay import load_document
from review import EXIT_BLOCKED
from review import EXIT_NEEDS_REVIEW
from review import render_markdown
from review import run_review
from review import _to_jsonable

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
INPUTS = SCRIPT_DIR.parent / "inputs"
RELEASES = SCRIPT_DIR.parent / "releases"

CASES = [
    ("inherited", "overlay-inherited.yaml"),
    ("explicit-public", "overlay-explicit-public.yaml"),
    ("removed-undetermined", "overlay-removed-undetermined.yaml"),
]


def build_case(name: str, overlay_name: str) -> int:
    release_dir = RELEASES / name
    release_dir.mkdir(parents=True, exist_ok=True)

    baseline_path = INPUTS / "openapi.yaml"
    overlay_path = INPUTS / overlay_name
    signoff_path = INPUTS / "sign-offs.json"

    final_doc = load_document(str(baseline_path))
    overlay_doc = load_document(str(overlay_path))
    apply_overlay(final_doc, overlay_doc)
    final_path = release_dir / "openapi.yaml"
    final_path.write_text(
        yaml.safe_dump(final_doc, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )

    validator_result = subprocess.run(
        [
            sys.executable,
            "-m",
            "openapi_spec_validator",
            str(final_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    validation_log = release_dir / "spec-validation.log"
    validation_log.write_text(
        f"$ {sys.executable} -m openapi_spec_validator {final_path}\n"
        f"exit_code: {validator_result.returncode}\n"
        f"--- stdout ---\n{validator_result.stdout}"
        f"--- stderr ---\n{validator_result.stderr}",
        encoding="utf-8",
    )
    try:
        validate(final_doc)
        structural = "valid"
    except OpenAPIError as error:
        structural = f"invalid: {error}"

    report = run_review(
        baseline_path,
        overlay_path,
        signoff_path,
        WORKSPACE,
    )
    (release_dir / "review.json").write_text(
        json.dumps(_to_jsonable(report), indent=2) + "\n",
        encoding="utf-8",
    )
    (release_dir / "review.md").write_text(
        render_markdown(report),
        encoding="utf-8",
    )
    gate_code = {
        "approved": 0,
        "needs-review": EXIT_NEEDS_REVIEW,
        "blocked": EXIT_BLOCKED,
    }[report.gate_verdict]

    print(
        f"{name:22s} structural={structural:7s} "
        f"gate={report.gate_verdict:12s} gate_exit={gate_code}"
    )
    return gate_code


def main() -> int:
    exit_codes = [build_case(name, overlay) for name, overlay in CASES]
    return 0 if all(code in (0, EXIT_NEEDS_REVIEW, EXIT_BLOCKED)
                    for code in exit_codes) else 1


if __name__ == "__main__":
    sys.exit(main())
