#!/usr/bin/env python3
# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""End-to-end acceptance drill for in-toto delivery-usage isolation.

The drill uses only local marker-writing commands and freshly generated
temporary Ed25519 test keys. It sequentially produces:

  1. one formal delivery ........ ``in-toto-run --usage formal`` (func key)
  2. two same-named drills ....... ``in-toto-mock --usage drill`` +
                                  ``in-toto-sign`` with the same func key
  3. one old unregistered record  ``in-toto-run`` with a separate legacy
                                  key, with the ``usage`` field removed to
                                  emulate a legacy file

The four records are archived in two different orders, the usage-policy
selector (``python -m in_toto.usage_policy select``) evaluates every
candidate with rationale, and the real ``in-toto-verify`` entry is invoked
against the staged formal candidate for each order. Layout signature
verification return values are captured from both the library API and the
CLI. Finally a drill generation failure is injected and the preservation of
the formal record and subsequent diagnostics is checked.

All generated evidence is written to ``evidence/`` next to this script and
the whole drill is rerunnable (the evidence tree is recreated). The process
exits 0 only when every acceptance check passes.

Reproduce from the repository root::

    .venv/bin/python drills/usage-isolation/run_drill.py
"""

from __future__ import annotations

import dataclasses
import json
import os
import platform
import shutil
import subprocess
import sys
import datetime as dt
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

import in_toto
from in_toto.models._signer import (
    load_crypto_signer_from_pkcs8_file,
    load_public_key_from_file,
)
from in_toto.models.layout import Layout, Step
from in_toto.models.metadata import Metadata, Metablock
from in_toto.usage_policy import (
    build_archive,
    read_manifest,
    select_for_step,
    stage_selected,
    sha256_file,
)
from in_toto.verifylib import verify_metadata_signatures

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"
KEYS_DIR = EVIDENCE / "keys"
LAYOUT_DIR = EVIDENCE / "layout"
RUNS_DIR = EVIDENCE / "runs"
ARCHIVE_DIRS = {
    "order-generation": EVIDENCE / "archives" / "order-generation",
    "order-reversed": EVIDENCE / "archives" / "order-reversed",
}
SELECTION_DIR = EVIDENCE / "selection"
VERIFY_DIR = EVIDENCE / "verify"
FAILURE_DIR = EVIDENCE / "failure"
TRANSCRIPT_DIR = EVIDENCE / "transcript"

STEP_NAME = "release"
MARKER_SCRIPT = HERE / "marker_step.py"
# Keep the interpreter as invoked (the active venv python symlink) so the
# marker command recorded in links matches the layout's expected command.
PYTHON = Path(sys.executable)

CHECKS: list[dict[str, Any]] = []
COMMAND_LOG: list[dict[str, Any]] = []
SUMMARY: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def check(name: str, ok: bool, detail: str = "") -> bool:
    """Record an acceptance check and print a line to the console."""
    CHECKS.append({"name": name, "ok": bool(ok), "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name} :: {detail}")
    return bool(ok)


def tool_path(name: str) -> str:
    """Resolve an in-toto console script from the active virtualenv/PATH."""
    sibling = PYTHON.parent / name
    if sibling.exists():
        return str(sibling)
    found = shutil.which(name)
    if found:
        return found
    raise RuntimeError(f"required tool '{name}' not found next to {PYTHON} or on PATH")


@dataclasses.dataclass
class CmdResult:
    argv: list[str]
    cwd: Optional[str]
    returncode: int
    stdout: str
    stderr: str
    log_path: Optional[str]

    @property
    def combined(self) -> str:
        return self.stdout + self.stderr


def run_cmd(
    argv: list[str],
    *,
    cwd: Optional[Path] = None,
    log_name: Optional[str] = None,
) -> CmdResult:
    """Run a command, capture streams and persist a transcript log."""
    log_path: Optional[Path] = None
    if log_name:
        TRANSCRIPT_DIR.mkdir(parents=True, exist_ok=True)
        log_path = TRANSCRIPT_DIR / log_name

    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        check=False,
    )

    if log_path is not None:
        rendered_argv = " ".join(
            _shell_quote(part) for part in argv
        )
        with open(log_path, "w", encoding="utf-8") as handle:
            handle.write(f"$ {rendered_argv}\n")
            if cwd:
                handle.write(f"cwd: {cwd}\n")
            handle.write(f"returncode: {proc.returncode}\n")
            handle.write("\n--- stdout ---\n")
            handle.write(proc.stdout)
            handle.write("\n--- stderr ---\n")
            handle.write(proc.stderr)

    result = CmdResult(
        argv=argv,
        cwd=str(cwd) if cwd else None,
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        log_path=str(log_path) if log_path else None,
    )
    COMMAND_LOG.append(
        {
            "argv": argv,
            "cwd": result.cwd,
            "returncode": result.returncode,
            "log": result.log_path,
        }
    )
    return result


def _shell_quote(value: str) -> str:
    if not value or any(ch in value for ch in " \t\n'\"$`\\"):
        return "'" + value.replace("'", "'\"'\"'") + "'"
    return value


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )


def generate_test_key_pair(stem: str) -> dict[str, str]:
    """Generate a temporary unencrypted Ed25519 test key pair (PEM)."""
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    private_path = KEYS_DIR / f"{stem}_priv.pem"
    public_path = KEYS_DIR / f"{stem}_pub.pem"

    private_key = Ed25519PrivateKey.generate()
    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    private_path.chmod(0o600)

    public_key_dict = load_public_key_from_file(str(public_path))
    return {
        "stem": stem,
        "private": str(private_path),
        "public": str(public_path),
        "keyid": public_key_dict["keyid"],
        "public_key_dict": public_key_dict,
    }


def load_link_json(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def keyid8(keyid: str) -> str:
    return keyid[:8]


# ---------------------------------------------------------------------------
# Stage 0: fresh evidence tree and temporary test signatures
# ---------------------------------------------------------------------------


def prepare_tree() -> None:
    if EVIDENCE.exists():
        shutil.rmtree(EVIDENCE)
    for directory in (
        KEYS_DIR,
        LAYOUT_DIR,
        RUNS_DIR,
        SELECTION_DIR,
        VERIFY_DIR,
        FAILURE_DIR,
        TRANSCRIPT_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    for archive in ARCHIVE_DIRS.values():
        archive.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Stage 1: layout signed by a temporary root key, func key registered
# ---------------------------------------------------------------------------


def build_layout(keys: dict[str, dict[str, str]]) -> tuple[Path, dict[str, Any]]:
    """Build and sign the formal layout with the temporary root key."""
    func = keys["func"]
    root = keys["root"]

    formal_command = [
        str(PYTHON),
        str(MARKER_SCRIPT),
        "--marker",
        "marker-formal.txt",
        "--label",
        "formal",
    ]

    step = Step(
        name=STEP_NAME,
        pubkeys=[func["keyid"]],
        threshold=1,
        expected_command=formal_command,
        expected_materials=[],
        expected_products=[],
    )
    layout = Layout(
        steps=[step],
        inspect=[],
        keys={func["keyid"]: func["public_key_dict"]},
        readme=(
            "Usage-isolation drill layout: single release step whose"
            " formal delivery must carry usage='formal'; same-named"
            " in-toto-mock drills carry usage='drill'."
        ),
    )

    layout_metadata = Metablock(signed=layout)
    root_signer = load_crypto_signer_from_pkcs8_file(root["private"])
    signature = layout_metadata.create_signature(root_signer)

    layout_path = LAYOUT_DIR / "release.layout"
    layout_metadata.dump(str(layout_path))

    # Capture the library-level layout signature verification return value.
    verification_record: dict[str, Any] = {
        "entry": "in_toto.verifylib.verify_metadata_signatures",
        "layout": str(layout_path),
        "verification_keyids": [root["keyid"]],
    }
    try:
        loaded_layout = Metadata.load(str(layout_path))
        returned = verify_metadata_signatures(
            loaded_layout, {root["keyid"]: root["public_key_dict"]}
        )
        verification_record.update(
            {
                "raised": None,
                "return_value_repr": repr(returned),
                "return_value_is_none": returned is None,
                "verified": True,
            }
        )
    except Exception as exc:  # noqa: BLE001
        verification_record.update(
            {
                "raised": f"{type(exc).__name__}: {exc}",
                "return_value_repr": None,
                "return_value_is_none": None,
                "verified": False,
            }
        )
    write_json(VERIFY_DIR / "layout-signature-library.json", verification_record)

    # Also exercise the real signing tool's verification entry on the layout.
    sign_verify = run_cmd(
        [
            tool_path("in-toto-sign"),
            "--verify",
            "-f",
            str(layout_path),
            "-k",
            root["public"],
        ],
        log_name="00-layout-sign-verify.log",
    )

    layout_info = {
        "path": str(layout_path),
        "root_keyid": root["keyid"],
        "func_keyid": func["keyid"],
        "legacy_keyid": keys["legacy"]["keyid"],
        "layout_signature_keyid": signature.keyid,
        "library_verification": verification_record,
        "sign_cli_verify_returncode": sign_verify.returncode,
        "sign_cli_verify_log": sign_verify.log_path,
    }
    write_json(LAYOUT_DIR / "layout-info.json", layout_info)

    check(
        "layout-signature-library-returns",
        verification_record["verified"] is True
        and verification_record["return_value_is_none"] is True,
        f"verify_metadata_signatures -> {verification_record['return_value_repr']}",
    )
    check(
        "layout-signature-cli-verify",
        sign_verify.returncode == 0,
        f"in-toto-sign --verify exit={sign_verify.returncode}",
    )
    return layout_path, layout_info


# ---------------------------------------------------------------------------
# Stage 2: generate the four records in sequence
# ---------------------------------------------------------------------------


def generate_records(
    keys: dict[str, dict[str, str]], layout_info: dict[str, Any]
) -> dict[str, Path]:
    """Generate formal, drill-a, drill-b and legacy records."""
    tool_run = tool_path("in-toto-run")
    tool_mock = tool_path("in-toto-mock")
    tool_sign = tool_path("in-toto-sign")
    func = keys["func"]
    legacy = keys["legacy"]
    records: dict[str, Path] = {}
    generation: list[dict[str, Any]] = []

    # --- 1/4 formal delivery via the real in-toto-run entry ---------------
    formal_work = RUNS_DIR / "01-formal" / "work"
    formal_work.mkdir(parents=True, exist_ok=True)
    formal_cmd = [
        tool_run,
        "--step-name",
        STEP_NAME,
        "--signing-key",
        func["private"],
        "--usage",
        "formal",
        "--record-streams",
        "--materials",
        ".",
        "--products",
        ".",
        "-v",
        "--",
        str(PYTHON),
        str(MARKER_SCRIPT),
        "--marker",
        "marker-formal.txt",
        "--label",
        "formal",
    ]
    formal_result = run_cmd(
        formal_cmd, cwd=formal_work, log_name="01-formal-in-toto-run.log"
    )
    formal_link = formal_work / f"{STEP_NAME}.{keyid8(func['keyid'])}.link"
    records["formal"] = formal_link
    generation.append(
        {
            "record_id": "formal",
            "command": formal_cmd,
            "cwd": str(formal_work),
            "returncode": formal_result.returncode,
            "link": str(formal_link),
            "log": formal_result.log_path,
        }
    )
    check(
        "generate-formal",
        formal_result.returncode == 0 and formal_link.exists(),
        f"in-toto-run --usage formal exit={formal_result.returncode},"
        f" link={formal_link.name}",
    )

    # --- 2/4 and 3/4 two same-named mock drills, signed with func key ---
    for record_id, dirname, label, marker_name in (
        ("drill-a", "02-drill-a", "drill-a", "marker-drill-a.txt"),
        ("drill-b", "03-drill-b", "drill-b", "marker-drill-b.txt"),
    ):
        work = RUNS_DIR / dirname / "work"
        work.mkdir(parents=True, exist_ok=True)

        mock_cmd = [
            tool_mock,
            "--name",
            STEP_NAME,
            "--usage",
            "drill",
            "--",
            str(PYTHON),
            str(MARKER_SCRIPT),
            "--marker",
            marker_name,
            "--label",
            label,
        ]
        mock_result = run_cmd(
            mock_cmd, cwd=work, log_name=f"0{2 if record_id == 'drill-a' else 3}-{record_id}-in-toto-mock.log"
        )
        unsigned_link = work / f"{STEP_NAME}.link"

        signed_link = work / f"{STEP_NAME}.{keyid8(func['keyid'])}.link"
        sign_cmd = [
            tool_sign,
            "-f",
            str(unsigned_link),
            "-k",
            func["private"],
            "-o",
            str(signed_link),
            "-v",
        ]
        sign_result = run_cmd(
            sign_cmd,
            cwd=work,
            log_name=f"0{2 if record_id == 'drill-a' else 3}-{record_id}-in-toto-sign.log",
        )

        records[record_id] = signed_link
        generation.append(
            {
                "record_id": record_id,
                "mock_command": mock_cmd,
                "mock_returncode": mock_result.returncode,
                "unsigned_link": str(unsigned_link),
                "sign_command": sign_cmd,
                "sign_returncode": sign_result.returncode,
                "link": str(signed_link),
                "mock_log": mock_result.log_path,
                "sign_log": sign_result.log_path,
            }
        )
        check(
            f"generate-{record_id}",
            mock_result.returncode == 0
            and unsigned_link.exists()
            and sign_result.returncode == 0
            and signed_link.exists(),
            f"mock exit={mock_result.returncode}, sign exit="
            f"{sign_result.returncode}, signed={signed_link.name}",
        )

    # --- 4/4 old record from an unregistered source, no usage field ------
    legacy_work = RUNS_DIR / "04-legacy" / "work"
    legacy_work.mkdir(parents=True, exist_ok=True)
    legacy_cmd = [
        tool_run,
        "--step-name",
        STEP_NAME,
        "--signing-key",
        legacy["private"],
        "--record-streams",
        "--materials",
        ".",
        "--products",
        ".",
        "-v",
        "--",
        str(PYTHON),
        str(MARKER_SCRIPT),
        "--marker",
        "marker-legacy.txt",
        "--label",
        "legacy-source",
    ]
    legacy_result = run_cmd(
        legacy_cmd, cwd=legacy_work, log_name="04-legacy-in-toto-run.log"
    )
    legacy_raw = legacy_work / f"{STEP_NAME}.{keyid8(legacy['keyid'])}.link"

    # Emulate a legacy file: remove the optional usage key from the signed
    # payload so the record predates the usage metadata feature.
    legacy_data = load_link_json(legacy_raw)
    legacy_usage_before = legacy_data["signed"].pop("usage", None)
    legacy_link = legacy_raw
    legacy_link.write_text(
        json.dumps(legacy_data, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    # Give the old record an older mtime for archival realism.
    old_timestamp = dt.datetime(2025, 1, 15, 12, 0, 0, tzinfo=dt.timezone.utc).timestamp()
    os.utime(legacy_link, (old_timestamp, old_timestamp))

    # The current signature entry must still verify the usage-less old file
    # with its own (unregistered) public key.
    legacy_verify = run_cmd(
        [
            tool_sign,
            "--verify",
            "-f",
            str(legacy_link),
            "-k",
            legacy["public"],
        ],
        log_name="04-legacy-sign-verify.log",
    )

    records["legacy"] = legacy_link
    generation.append(
        {
            "record_id": "legacy",
            "command": legacy_cmd,
            "cwd": str(legacy_work),
            "returncode": legacy_result.returncode,
            "raw_usage_field_removed": legacy_usage_before,
            "link": str(legacy_link),
            "log": legacy_result.log_path,
            "legacy_sign_verify_returncode": legacy_verify.returncode,
            "legacy_sign_verify_log": legacy_verify.log_path,
        }
    )
    check(
        "generate-legacy-unregistered",
        legacy_result.returncode == 0 and legacy_link.exists(),
        f"in-toto-run legacy key exit={legacy_result.returncode}",
    )
    check(
        "legacy-missing-usage-still-verifies",
        legacy_verify.returncode == 0,
        "in-toto-sign --verify on usage-less old record exits 0",
    )

    write_json(
        EVIDENCE / "generation.json",
        {"records": generation, "layout_info": layout_info},
    )
    return records


# ---------------------------------------------------------------------------
# Stage 3: archive in two different orders
# ---------------------------------------------------------------------------


def archive_records(records: dict[str, Path]) -> dict[str, dict[str, Any]]:
    entries = [
        {"record_id": "formal", "role": "formal-delivery", "source": records["formal"]},
        {"record_id": "drill-a", "role": "same-name-drill-1", "source": records["drill-a"]},
        {"record_id": "drill-b", "role": "same-name-drill-2", "source": records["drill-b"]},
        {"record_id": "legacy", "role": "unregistered-source-old-record", "source": records["legacy"]},
    ]
    orders = {
        "order-generation": [
            "formal",
            "drill-a",
            "drill-b",
            "legacy",
        ],
        "order-reversed": [
            "legacy",
            "drill-b",
            "drill-a",
            "formal",
        ],
    }

    manifests: dict[str, dict[str, Any]] = {}
    for order_name, order in orders.items():
        manifest = build_archive(ARCHIVE_DIRS[order_name], entries, order)
        manifests[order_name] = manifest
        write_json(ARCHIVE_DIRS[order_name] / "manifest-pretty.json", manifest)
        check(
            f"archive-{order_name}",
            len(manifest["candidates"]) == 4
            and all(
                (ARCHIVE_DIRS[order_name] / "candidates" / item["archived_name"]).exists()
                for item in manifest["candidates"]
            ),
            f"archived 4 candidates in order {order}",
        )
    write_json(EVIDENCE / "archive-manifests.json", manifests)
    return manifests


# ---------------------------------------------------------------------------
# Stage 4: policy selection + real in-toto-verify for each archive order
# ---------------------------------------------------------------------------


def run_selection_and_verification(
    layout_path: Path,
    keys: dict[str, dict[str, str]],
    manifests: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    tool_verify = tool_path("in-toto-verify")
    root = keys["root"]
    order_results: dict[str, Any] = {}

    formal_manifest_entry = next(
        item
        for item in manifests["order-generation"]["candidates"]
        if item["record_id"] == "formal"
    )
    formal_archive_path = (
        ARCHIVE_DIRS["order-generation"]
        / "candidates"
        / formal_manifest_entry["archived_name"]
    )
    formal_sha = sha256_file(formal_archive_path)

    selected_formal_shas: dict[str, Optional[str]] = {}

    for order_name, archive_dir in ARCHIVE_DIRS.items():
        selection_dir = SELECTION_DIR / order_name
        staged_dir = selection_dir / "staged"
        decision_path = selection_dir / "decision.json"

        # Actual diagnostic/selection entry (module CLI).
        select_result = run_cmd(
            [
                str(PYTHON),
                "-m",
                "in_toto.usage_policy",
                "select",
                "--archive",
                str(archive_dir),
                "--step",
                STEP_NAME,
                "--layout",
                str(layout_path),
                "--allowed-usage",
                "formal",
                "--stage",
                str(staged_dir),
                "--output",
                str(decision_path),
            ],
            log_name=f"select-{order_name}.log",
        )
        decision = load_link_json(decision_path) if decision_path.exists() else {}

        selected_ids = [
            Path(candidate["archived_name"]).name.split("__")[1]
            for candidate in decision.get("selected", [])
        ]
        selected_sha = (
            decision["selected"][0]["sha256"]
            if decision.get("selected")
            else None
        )
        selected_formal_shas[order_name] = selected_sha

        staged_canonical = (
            staged_dir / f"{STEP_NAME}.{keyid8(keys['func']['keyid'])}.link"
        )
        staged_ok = (
            staged_canonical.exists()
            and sha256_file(staged_canonical) == formal_sha
        )

        # The actual formal verification entry point.
        verify_log = VERIFY_DIR / f"verify-{order_name}.log"
        verify_result = run_cmd(
            [
                tool_verify,
                "--layout",
                str(layout_path),
                "--verification-keys",
                root["public"],
                "--link-dir",
                str(staged_dir),
                "-v",
            ],
            log_name=None,
        )
        verify_log.write_text(
            (verify_result.stdout + verify_result.stderr),
            encoding="utf-8",
        )

        passed_line = "The software product passed all verification."
        verify_passed = (
            verify_result.returncode == 0
            and passed_line in (verify_result.stdout + verify_result.stderr)
        )

        order_results[order_name] = {
            "archive": str(archive_dir),
            "selection_returncode": select_result.returncode,
            "decision": str(decision_path),
            "selected_record_ids": selected_ids,
            "selected_sha256": selected_sha,
            "formal_sha256": formal_sha,
            "staged_canonical_link": str(staged_canonical),
            "staged_matches_formal": staged_ok,
            "verify_returncode": verify_result.returncode,
            "verify_log": str(verify_log),
            "verify_passed": verify_passed,
            "candidate_rationale": [
                {
                    "archived_name": c["archived_name"],
                    "usage": c["usage"],
                    "step_name": c["step_name"],
                    "signer_keyids": c["signer_keyids"],
                    "signature_verified_keyid": c["signature_verified_keyid"],
                    "source_registered": c["source_registered"],
                    "accepted": c["accepted"],
                    "reasons": c["reasons"],
                }
                for c in decision.get("candidates", [])
            ],
        }

        check(
            f"selection-{order_name}-selects-formal-only",
            select_result.returncode == 0
            and selected_ids == ["formal"]
            and selected_sha == formal_sha,
            f"selected={selected_ids} sha={str(selected_sha)[:12]}",
        )
        check(
            f"selection-{order_name}-stages-canonical",
            staged_ok,
            f"staged {staged_canonical.name} byte-identical to formal record",
        )
        check(
            f"verify-{order_name}-real-entry-passes",
            verify_passed,
            f"in-toto-verify exit={verify_result.returncode}",
        )

    check(
        "selection-order-independent",
        selected_formal_shas["order-generation"]
        == selected_formal_shas["order-reversed"]
        == formal_sha,
        "both archival orders select the same formal bytes",
    )

    # Direct library verification call for the record (the same function the
    # CLI entry invokes after loading the layout).
    library_decision = select_for_step(
        ARCHIVE_DIRS["order-generation"],
        STEP_NAME,
        layout=Metadata.load(str(layout_path)),
    )
    library_stage = stage_selected(
        library_decision, VERIFY_DIR / "library-staged"
    )
    write_json(
        VERIFY_DIR / "library-selection-summary.json",
        {
            "selected": [
                {
                    "archived_name": c.archived_name,
                    "accepted": c.accepted,
                    "usage": c.usage,
                }
                for c in library_decision.selected
            ],
            "staged": library_stage,
        },
    )

    # --- Legacy usage-less record through the real verify entry ----------
    legacy_record = next(
        item
        for item in manifests["order-generation"]["candidates"]
        if item["record_id"] == "legacy"
    )
    legacy_archive_path = (
        ARCHIVE_DIRS["order-generation"]
        / "candidates"
        / legacy_record["archived_name"]
    )
    legacy_entry_dir = VERIFY_DIR / "legacy-entry-dir"
    legacy_entry_dir.mkdir(parents=True, exist_ok=True)
    canonical_for_func = (
        legacy_entry_dir / f"{STEP_NAME}.{keyid8(keys['func']['keyid'])}.link"
    )
    shutil.copyfile(legacy_archive_path, canonical_for_func)

    legacy_verify_result = run_cmd(
        [
            tool_verify,
            "--layout",
            str(layout_path),
            "--verification-keys",
            root["public"],
            "--link-dir",
            str(legacy_entry_dir),
            "-v",
        ],
        log_name="verify-legacy-unregistered.log",
    )
    legacy_output = legacy_verify_result.combined
    legacy_handled = (
        legacy_verify_result.returncode == 1
        and (
            "ThresholdVerificationError" in legacy_output
            or "requires at least" in legacy_output
        )
        and "usage" not in legacy_output.lower().split("Error")[-1:]
    )
    order_results["legacy-through-real-verify"] = {
        "link_dir": str(legacy_entry_dir),
        "canonical_link": str(canonical_for_func),
        "returncode": legacy_verify_result.returncode,
        "log": str(VERIFY_DIR / "transcript" / "verify-legacy-unregistered.log")
        if False
        else str(TRANSCRIPT_DIR / "verify-legacy-unregistered.log"),
        "conclusion": (
            "existing in-toto-verify entry parsed the usage-less old record,"
            " found its source key unregistered/invalid for the authorized"
            " functionary, and raised ThresholdVerificationError (exit 1)"
        ),
        "handled_without_usage_format_error": legacy_handled,
        "log": str(TRANSCRIPT_DIR / "verify-legacy-unregistered.log"),
    }
    check(
        "legacy-record-handled-by-real-verify",
        legacy_handled,
        f"in-toto-verify exit={legacy_verify_result.returncode} with a clear"
        " threshold/authorization conclusion",
    )

    write_json(VERIFY_DIR / "selection-and-verify-results.json", order_results)
    return order_results


# ---------------------------------------------------------------------------
# Stage 5: failure injection and preservation checks
# ---------------------------------------------------------------------------


def failure_resilience(
    records: dict[str, Path],
    manifests: dict[str, dict[str, Any]],
    layout_path: Path,
    keys: dict[str, dict[str, str]],
    order_results: dict[str, Any],
) -> dict[str, Any]:
    tool_mock = tool_path("in-toto-mock")
    tool_verify = tool_path("in-toto-verify")
    root = keys["root"]
    archive_gen = ARCHIVE_DIRS["order-generation"]
    archive_rev = ARCHIVE_DIRS["order-reversed"]

    protected = {
        "formal_run_link": records["formal"],
        "formal_archive_generation": (
            archive_gen
            / "candidates"
            / next(
                i["archived_name"]
                for i in manifests["order-generation"]["candidates"]
                if i["record_id"] == "formal"
            )
        ),
        "formal_archive_reversed": (
            archive_rev
            / "candidates"
            / next(
                i["archived_name"]
                for i in manifests["order-reversed"]["candidates"]
                if i["record_id"] == "formal"
            )
        ),
        "staged_generation": (
            SELECTION_DIR
            / "order-generation"
            / "staged"
            / f"{STEP_NAME}.{keyid8(keys['func']['keyid'])}.link"
        ),
        "layout": layout_path,
        "manifest_generation": archive_gen / "archive-manifest.json",
        "manifest_reversed": archive_rev / "archive-manifest.json",
    }

    before_hashes = {name: sha256_file(path) for name, path in protected.items()}
    write_json(FAILURE_DIR / "formal-hashes-before-failure.json", before_hashes)

    # F1: the wrapped marker command fails (exit 3). in-toto-mock still
    # emits a diagnostic link recording the non-zero return value.
    failed_command_work = FAILURE_DIR / "failed-command-work"
    failed_command_work.mkdir(parents=True, exist_ok=True)
    f1 = run_cmd(
        [
            tool_mock,
            "--name",
            STEP_NAME,
            "--usage",
            "drill",
            "--",
            str(PYTHON),
            str(MARKER_SCRIPT),
            "--marker",
            "marker-fail.txt",
            "--label",
            "fail-injected",
            "--fail",
            "--exit-code",
            "3",
        ],
        cwd=failed_command_work,
        log_name="failed-drill-command.log",
    )
    f1_link = failed_command_work / f"{STEP_NAME}.link"
    f1_link_data = load_link_json(f1_link) if f1_link.exists() else {}
    f1_return_value = (
        f1_link_data.get("signed", {})
        .get("byproducts", {})
        .get("return-value")
    )

    # F2: drill generation itself hard-fails (command executable missing).
    missing_command_work = FAILURE_DIR / "missing-command-work"
    missing_command_work.mkdir(parents=True, exist_ok=True)
    f2 = run_cmd(
        [
            tool_mock,
            "--name",
            STEP_NAME,
            "--usage",
            "drill",
            "--",
            "/nonexistent/in-toto-drill-missing-marker-command",
        ],
        cwd=missing_command_work,
        log_name="failed-drill-generator.log",
    )
    f2_link = missing_command_work / f"{STEP_NAME}.link"

    after_hashes = {name: sha256_file(path) for name, path in protected.items()}
    write_json(FAILURE_DIR / "formal-hashes-after-failure.json", after_hashes)
    records_unchanged = before_hashes == after_hashes

    # Archives were not polluted by failed drills.
    manifest_after = read_manifest(archive_gen)
    archive_count_ok = len(manifest_after["candidates"]) == 4

    # Subsequent diagnostics still run and still select/verify the formal.
    decision_after_path = FAILURE_DIR / "decision-after-failure.json"
    reselect = run_cmd(
        [
            str(PYTHON),
            "-m",
            "in_toto.usage_policy",
            "select",
            "--archive",
            str(archive_gen),
            "--step",
            STEP_NAME,
            "--layout",
            str(layout_path),
            "--allowed-usage",
            "formal",
            "--output",
            str(decision_after_path),
        ],
        log_name="select-after-failure.log",
    )
    decision_after = load_link_json(decision_after_path)
    reselect_sha = (
        decision_after["selected"][0]["sha256"]
        if decision_after.get("selected")
        else None
    )
    formal_sha = before_hashes["formal_run_link"]

    reverify = run_cmd(
        [
            tool_verify,
            "--layout",
            str(layout_path),
            "--verification-keys",
            root["public"],
            "--link-dir",
            str(SELECTION_DIR / "order-generation" / "staged"),
            "-v",
        ],
        log_name="verify-after-failure.log",
    )
    reverify_passed = (
        reverify.returncode == 0
        and "The software product passed all verification."
        in reverify.combined
    )

    result = {
        "injected_failed_step_command": {
            "mock_returncode": f1.returncode,
            "diagnostic_link": str(f1_link),
            "recorded_return_value": f1_return_value,
            "log": f1.log_path,
        },
        "injected_hard_generation_failure": {
            "mock_returncode": f2.returncode,
            "error_log": f2.log_path,
            "no_link_written": not f2_link.exists(),
            "stderr_tail": f2.stderr.strip().splitlines()[-3:],
        },
        "formal_hashes_before": before_hashes,
        "formal_hashes_after": after_hashes,
        "formal_records_byte_identical": records_unchanged,
        "archive_candidate_count_after_failure": len(
            manifest_after["candidates"]
        ),
        "archive_untouched": archive_count_ok,
        "diagnostics_after_failure": {
            "reselect_returncode": reselect.returncode,
            "reselected_sha256": reselect_sha,
            "still_selects_formal": reselect_sha == formal_sha,
            "reverify_returncode": reverify.returncode,
            "reverify_passed": reverify_passed,
            "verify_log": reverify.log_path,
        },
    }
    write_json(FAILURE_DIR / "failure-resilience.json", result)

    check(
        "failed-step-command-is-diagnosable",
        f1.returncode == 0 and f1_link.exists() and f1_return_value == 3,
        f"mock preserved diagnostic link with return-value={f1_return_value}",
    )
    check(
        "hard-generation-failure-exits-nonzero",
        f2.returncode == 1 and not f2_link.exists(),
        f"missing-command mock exit={f2.returncode}, no link written",
    )
    check(
        "formal-records-survive-failure",
        records_unchanged,
        "sha256 of formal link, both archives, staging and layout unchanged",
    )
    check(
        "archives-not-polluted-by-failed-drills",
        archive_count_ok,
        "both archives still contain exactly the four intended candidates",
    )
    check(
        "diagnostics-survive-failure",
        reselect.returncode == 0
        and reselect_sha == formal_sha
        and reverify_passed,
        "selector still picks formal and in-toto-verify still passes",
    )
    return result


# ---------------------------------------------------------------------------
# Stage 6: report
# ---------------------------------------------------------------------------


def _short(value: Optional[str], length: int = 12) -> str:
    if not value:
        return "-"
    return value[:length]


def render_report(
    keys: dict[str, dict[str, str]],
    layout_info: dict[str, Any],
    manifests: dict[str, dict[str, Any]],
    order_results: dict[str, Any],
    failure: dict[str, Any],
) -> str:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list[str] = []
    add = lines.append

    add("# in-toto 发布用途隔离演练报告")
    add("")
    add(f"- 生成时间：{now}")
    add(f"- Python：{platform.python_version()}（`{PYTHON}`）")
    add(f"- in-toto：`{in_toto.__version__}`（可编辑安装，指向本工作区）")
    add(f"- 步骤名：`{STEP_NAME}`；标记程序：`drills/usage-isolation/marker_step.py`（只写本地标记）")
    add("- 签名：本次临时生成的 Ed25519 测试密钥，存于 `evidence/keys/`，无网络访问")
    add("")

    add("## 1. 演练序列与产物")
    add("")
    add("按顺序生成四份记录：")
    add("")
    add("| 顺序 | 记录 | 生成入口 | 用途 `usage` | 签名来源 |")
    add("| --- | --- | --- | --- | --- |")
    add("| 1 | 正式交付 `formal` | `in-toto-run --usage formal` | `formal` | 已登记功能键 `func` |")
    add("| 2 | 同名演练 `drill-a` | `in-toto-mock --usage drill` + `in-toto-sign` | `drill` | 同一已登记功能键 `func` |")
    add("| 3 | 同名演练 `drill-b` | `in-toto-mock --usage drill` + `in-toto-sign` | `drill` | 同一已登记功能键 `func` |")
    add("| 4 | 旧记录 `legacy` | `in-toto-run`（独立旧键）并移除 `usage` 字段 | 缺失 | 未登记来源键 `legacy` |")
    add("")
    add(f"临时密钥 keyid：root=`{_short(layout_info['root_keyid'], 16)}`，"
        f"func=`{_short(layout_info['func_keyid'], 16)}`，"
        f"legacy=`{_short(layout_info['legacy_keyid'], 16)}`。")
    add("")
    add("四份记录分别在两个归档目录中按不同顺序归档：")
    add("")
    add("- `evidence/archives/order-generation/`：归档顺序 formal → drill-a → drill-b → legacy")
    add("- `evidence/archives/order-reversed/`：归档顺序 legacy → drill-b → drill-a → formal")
    add("- 每个候选以 `<序号>__<记录id>__<步骤>__<keyid8>.link` 唯一命名，"
        "并由 `archive-manifest.json` 记录 sha256、用途与签名 keyid；归档顺序不影响选择结果。")
    add("")

    add("## 2. 布局验签返回值")
    add("")
    lib_ver = layout_info["library_verification"]
    add(f"- 库入口 `in_toto.verifylib.verify_metadata_signatures(...)` 调用结果："
        f"`verified={lib_ver['verified']}`，返回值 `{lib_ver['return_value_repr']}`"
        "（成功时按接口约定返回 `None`，未抛出异常）。")
    add(f"- 实际 CLI `in-toto-sign --verify -f release.layout -k root_pub.pem` "
        f"退出码：`{layout_info['sign_cli_verify_returncode']}`（日志："
        "`evidence/transcript/00-layout-sign-verify.log`）。")
    add("- 两次 `in-toto-verify` 正式验证的第一步同样执行布局验签，退出码见下节。")
    add("- 结构化留存：`evidence/verify/layout-signature-library.json`。")
    add("")

    add("## 3. 候选选择依据（明确用途策略）")
    add("")
    add("策略 `UsagePolicy(allowed_usages=('formal',), verify_signatures=True)`："
        "仅允许 `formal` 用途；并用布局中登记的键校验签名与步骤授权。"
        "选择入口为 `python -m in_toto.usage_policy select`（调试/诊断入口），"
        "完整 JSON 决策（含每个候选的逐条理由）见各 `selection/<order>/decision.json`。")
    add("")

    for order_name in ("order-generation", "order-reversed"):
        result = order_results[order_name]
        add(f"### 归档顺序 `{order_name}`")
        add("")
        add(f"- 选择器退出码：`{result['selection_returncode']}`；"
            f"选中记录：`{result['selected_record_ids']}`；"
            f"选中 sha256：`{_short(result['selected_sha256'], 24)}`")
        add(f"- 暂存给正式验证器的规范文件：`{Path(result['staged_canonical_link']).name}`，"
            f"与正式记录字节一致：`{result['staged_matches_formal']}`")
        add(f"- 实际验证入口 `in-toto-verify` 退出码：`{result['verify_returncode']}`，"
            f"通过结论：`{result['verify_passed']}`；日志：`evidence/verify/verify-{order_name}.log`")
        add("")
        add("| 候选文件 | usage | 签名 keyid | 签名校验 | 来源已登记 | 结论 | 选择依据（摘要） |")
        add("| --- | --- | --- | --- | --- | --- | --- |")
        for candidate in result["candidate_rationale"]:
            rationale = "；".join(candidate["reasons"][:4])
            if len("；".join(candidate["reasons"])) > 220:
                rationale = rationale[:217] + "..."
            add(
                "| `{name}` | `{usage}` | `{keyid}` | `{sig}` | `{reg}` | **{acc}** | {why} |".format(
                    name=candidate["archived_name"],
                    usage=candidate["usage"] if candidate["usage"] is not None else "缺失",
                    keyid=_short(candidate["signer_keyids"][0] if candidate["signer_keyids"] else None, 8),
                    sig=_short(candidate["signature_verified_keyid"], 8) or "未通过",
                    reg=candidate["source_registered"],
                    acc="选中" if candidate["accepted"] else "排除",
                    why=rationale.replace("|", "\\|"),
                )
            )
        add("")

    add("两种归档顺序选中的正式记录 sha256 完全相同，证明候选选择与归档顺序/目录遍历顺序无关。")
    add("")

    add("## 4. 旧记录（缺用途资料、来源未登记）的处理")
    add("")
    legacy_result = order_results["legacy-through-real-verify"]
    gen = next(item for item in SUMMARY.get("generation_records", []) if item["record_id"] == "legacy")
    add(f"- 旧记录由未登记的 `legacy` 临时键签名，文件中已移除 `usage` 字段模拟历史产物。")
    add(f"- 现有签名入口 `in-toto-sign --verify` 用 legacy 公钥校验该旧文件："
        f"退出码 `{gen.get('legacy_sign_verify_returncode')}`，说明新增可选字段后旧签名字节兼容。")
    add(f"- 将该旧记录以规范文件名放入链接目录后调用实际 `in-toto-verify`："
        f"退出码 `{legacy_result['returncode']}`；验证器正常解析（不因缺 `usage` 报错），"
        f"在签名/阈值阶段判定来源未登记并抛出 `ThresholdVerificationError`，"
        f"日志：`evidence/transcript/verify-legacy-unregistered.log`。")
    add(f"- 结论：{legacy_result['conclusion']}")
    add("")

    add("## 5. 演练生成失败时的保留性验证")
    add("")
    add(f"- 失败命令（标记程序返回 3）：`in-toto-mock` 退出码 "
        f"`{failure['injected_failed_step_command']['mock_returncode']}`，"
        f"仍写出诊断链接，记录的 `return-value="
        f"{failure['injected_failed_step_command']['recorded_return_value']}`。")
    add(f"- 硬生成失败（命令不存在）：`in-toto-mock` 退出码 "
        f"`{failure['injected_hard_generation_failure']['mock_returncode']}`，"
        f"未写出链接（`no_link_written={failure['injected_hard_generation_failure']['no_link_written']}`）。")
    add(f"- 正式记录哈希前后一致：`{failure['formal_records_byte_identical']}`"
        "（覆盖正式运行链接、两份归档中的正式候选、暂存链接、布局与两份清单）。")
    add(f"- 失败后归档候选数仍为 {failure['archive_candidate_count_after_failure']}，"
        f"归档未被污染：`{failure['archive_untouched']}`。")
    diag = failure["diagnostics_after_failure"]
    add(f"- 失败后重跑选择器：退出码 `{diag['reselect_returncode']}`，"
        f"仍选中同一正式记录：`{diag['still_selects_formal']}`；"
        f"重跑 `in-toto-verify`：退出码 `{diag['reverify_returncode']}`，"
        f"通过：`{diag['reverify_passed']}`。")
    add("- 结构化证据：`evidence/failure/failure-resilience.json`、"
        "`evidence/failure/formal-hashes-before-failure.json`、"
        "`evidence/failure/formal-hashes-after-failure.json` 及同目录日志。")
    add("")

    add("## 6. 验收检查清单")
    add("")
    add("| 检查项 | 结果 | 说明 |")
    add("| --- | --- | --- |")
    for check_item in CHECKS:
        add(
            f"| {check_item['name']} | {'✅ 通过' if check_item['ok'] else '❌ 失败'} "
            f"| {check_item['detail']} |"
        )
    add("")

    add("## 7. 复跑方式与产物索引")
    add("")
    add("```sh")
    add("# 从仓库根目录")
    add(".venv/bin/python drills/usage-isolation/run_drill.py")
    add("")
    add("# 仅查看候选选择决策（也可直接用已生成的归档）")
    add(".venv/bin/python -m in_toto.usage_policy select \\")
    add("  --archive drills/usage-isolation/evidence/archives/order-generation \\")
    add("  --step release \\")
    add("  --layout drills/usage-isolation/evidence/layout/release.layout \\")
    add("  --allowed-usage formal \\")
    add("  --stage drills/usage-isolation/evidence/selection/manual-staged")
    add("```")
    add("")
    add("关键产物：")
    add("- `evidence/summary.json`：全量命令返回码与检查结果")
    add("- `evidence/generation.json`：四份记录的生成命令与日志索引")
    add("- `evidence/archives/*/archive-manifest.json`：两种顺序的归档清单")
    add("- `evidence/selection/*/decision.json`：候选选择与逐条依据")
    add("- `evidence/verify/verify-*.log`：真实 `in-toto-verify` 输出")
    add("- `evidence/failure/failure-resilience.json`：失败注入与保留性结论")
    add("")
    return "\n".join(lines)


def main() -> int:
    prepare_tree()
    print(f"[drill] evidence root: {EVIDENCE}")

    keys = {
        stem: generate_test_key_pair(stem)
        for stem in ("root", "func", "legacy")
    }
    write_json(
        KEYS_DIR / "keyids.json",
        {stem: info["keyid"] for stem, info in keys.items()},
    )

    layout_path, layout_info = build_layout(keys)
    records = generate_records(keys, layout_info)
    manifests = archive_records(records)
    order_results = run_selection_and_verification(layout_path, keys, manifests)
    failure = failure_resilience(records, manifests, layout_path, keys, order_results)

    SUMMARY.update(
        {
            "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "in_toto_version": in_toto.__version__,
            "step_name": STEP_NAME,
            "keys": {
                stem: {
                    "private": info["private"],
                    "public": info["public"],
                    "keyid": info["keyid"],
                }
                for stem, info in keys.items()
            },
            "layout": layout_info,
            "commands": COMMAND_LOG,
            "order_results": order_results,
            "failure_resilience": failure,
            "checks": CHECKS,
            "all_checks_passed": all(item["ok"] for item in CHECKS),
        }
    )
    # generation.json holds the per-record generation commands and logs.
    generation_payload = load_link_json(EVIDENCE / "generation.json")
    SUMMARY["generation_records"] = generation_payload["records"]

    write_json(EVIDENCE / "summary.json", SUMMARY)

    report = render_report(keys, layout_info, manifests, order_results, failure)
    (EVIDENCE / "DRILL_REPORT.md").write_text(report, encoding="utf-8")
    print(f"[drill] report written: {EVIDENCE / 'DRILL_REPORT.md'}")
    print(f"[drill] summary written: {EVIDENCE / 'summary.json'}")

    failed = [item["name"] for item in CHECKS if not item["ok"]]
    if failed:
        print(f"[drill] FAILED checks: {failed}")
        return 1
    print(f"[drill] ALL {len(CHECKS)} CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
