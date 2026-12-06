"""World construction and evidence helpers for the undo-plan matrix.

A "world" is one FileStorage database under an evidence act directory,
seeded with two persistent objects (``root.alpha`` and ``root.beta``),
each carrying several committed versions.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import transaction
from ZODB import DB
from ZODB.FileStorage import FileStorage

from ZODB import undoplan

from .labmodel import LabRecord

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"
EVIDENCE_ROOT = REPO_ROOT / "undo-plan-evidence"

DESC_INIT = "init"
DESC_ALPHA_V1 = "alpha-v1"
DESC_BETA_V1 = "beta-v1"
DESC_ALPHA_BAD = "alpha-bad"
DESC_BETA_BAD = "beta-bad"

DESC_UNRELATED = "beta-unrelated-commit"
DESC_CONFLICT_ALPHA = "alpha-conflict-commit"
DESC_BATCH_CONFLICT_BETA = "beta-batch-conflict"
DESC_STORAGE_CONFLICT = "beta-storage-conflict"

ALPHA_V0 = "A-v0"
ALPHA_V1 = "A-v1"
ALPHA_BAD = "A-BAD"
ALPHA_RIVAL = "A-RIVAL-CONFLICT"

BETA_V0 = "B-v0"
BETA_V1 = "B-v1"
BETA_BAD = "B-BAD"
BETA_UNRELATED = "B-UNRELATED-COMMIT"
BETA_BATCH_CONFLICT = "B-RIVAL-BATCH-CONFLICT"
BETA_STORAGE_CONFLICT = "B-STORAGE-CONFLICT"


def commit_note(description: str, user: str = "maintainer") -> None:
    """Set user/note on the current transaction and commit it."""
    txn = transaction.get()
    txn.setUser(user, "/undo-lab")
    txn.note(description)
    transaction.commit()


def create_world(run_dir: Path | str) -> dict[str, str]:
    """Seed a fresh database with the shared two-object history.

    History (each line is one committed transaction):

    * initial database creation (ZODB)
    * init          : alpha=A-v0, beta=B-v0
    * alpha-v1      : alpha=A-v1
    * beta-v1       : beta=B-v1
    * alpha-bad     : alpha=A-BAD
    * beta-bad      : beta=B-BAD
    """
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / "Data.fs"
    if path.exists():
        raise FileExistsError(f"refusing to overwrite existing world: {path}")

    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()

    root.alpha = LabRecord(ALPHA_V0, "alpha initial")
    root.beta = LabRecord(BETA_V0, "beta initial")
    commit_note(DESC_INIT)

    root.alpha.value = ALPHA_V1
    commit_note(DESC_ALPHA_V1)

    root.beta.value = BETA_V1
    commit_note(DESC_BETA_V1)

    root.alpha.value = ALPHA_BAD
    commit_note(DESC_ALPHA_BAD)

    root.beta.value = BETA_BAD
    commit_note(DESC_BETA_BAD)

    meta = {
        "path": str(path),
        "alpha_oid": root.alpha._p_oid.hex(),
        "beta_oid": root.beta._p_oid.hex(),
        "alpha_bad_tid": "",
        "beta_bad_tid": "",
    }
    history = undoplan.inspect_storage(storage)
    tid_by_desc = {txn["description"]: txn["tid"] for txn in history["transactions"]}
    meta["alpha_bad_tid"] = tid_by_desc[DESC_ALPHA_BAD]
    meta["beta_bad_tid"] = tid_by_desc[DESC_BETA_BAD]

    conn.close()
    db.close()
    return meta


def open_session(path: Path | str):
    """Open a fresh storage/DB/connection triple (one connection)."""
    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    return storage, db, conn


def close_session(storage, db, conn) -> None:
    try:
        if conn is not None:
            conn.close()
    finally:
        if db is not None:
            db.close()
        elif storage is not None:
            storage.close()


def inject_commit(
    conn, *, object_attr: str, value: str, description: str,
    user: str = "connection-2",
) -> dict[str, str]:
    """Perform the intervening commit through a second connection."""
    obj = getattr(conn.root(), object_attr)
    obj.value = value
    commit_note(description, user=user)
    return {
        "object": object_attr,
        "oid": obj._p_oid.hex(),
        "value": value,
        "description": description,
        "user": user,
    }


def worker_env() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(SRC_ROOT) + (os.pathsep + existing if existing else "")
    return env


def run_worker_subprocess(
    plan_path: Path | str, act_dir: Path | str, timeout: int = 180
) -> dict[str, Any]:
    """Run the plan executor as a separate background worker process."""
    plan_path = Path(plan_path)
    act_dir = Path(act_dir)
    result_path = act_dir / "result.json"
    cmd = [
        sys.executable,
        "-m",
        "ZODB.undoplan",
        "execute",
        str(plan_path),
        "--result",
        str(result_path),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        env=worker_env(),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    (act_dir / "executor.stdout.log").write_text(proc.stdout, encoding="utf-8")
    (act_dir / "executor.stderr.log").write_text(proc.stderr, encoding="utf-8")
    result: dict[str, Any] | None = None
    if result_path.exists():
        result = json.loads(result_path.read_text(encoding="utf-8"))
    return {
        "cmd": cmd,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "result": result,
        "result_path": str(result_path),
    }


def dump_fsdump(path: Path | str, output_path: Path | str) -> int:
    """Capture the raw ``fsdump`` transaction/record listing."""
    cmd = [
        sys.executable,
        "-c",
        "from ZODB.FileStorage.fsdump import fsdump; import sys; "
        "fsdump(sys.argv[1])",
        str(path),
    ]
    proc = subprocess.run(
        cmd, cwd=str(REPO_ROOT), env=worker_env(),
        capture_output=True, text=True, timeout=120,
    )
    text = proc.stdout
    if proc.stderr:
        text += "\n[stderr]\n" + proc.stderr
    Path(output_path).write_text(text, encoding="utf-8")
    return proc.returncode


def verify_world(path: Path | str) -> dict[str, Any]:
    """Reopen the database with a brand-new connection and inspect it."""
    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    try:
        root = conn.root()
        objects = {
            "alpha": {
                "oid": root.alpha._p_oid.hex(),
                "value": root.alpha.value,
                "label": getattr(root.alpha, "label", ""),
            },
            "beta": {
                "oid": root.beta._p_oid.hex(),
                "value": root.beta.value,
                "label": getattr(root.beta, "label", ""),
            },
        }
        history = undoplan.inspect_storage(storage)
    finally:
        conn.close()
        db.close()
    return {"objects_reopened": objects, "history": history}


def undo_transactions(history: dict[str, Any]) -> list[dict[str, Any]]:
    """Return transactions written by the plan executor (undo batches)."""
    return [
        txn
        for txn in history["transactions"]
        if txn["description"].startswith("undo-plan ")
    ]


def txn_by_description(history: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {txn["description"]: txn for txn in history["transactions"]}
