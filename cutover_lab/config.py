"""Environment and path configuration for the cutover lab."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
WORKSPACE_DIR = PACKAGE_DIR.parent


def _runtime_root() -> Path:
    """Return the shared runtime directory.

    Inside the Linux lab the worktree is mounted at ``/work`` and the
    package lives at ``/work/cutover_lab``; runtime coordination files are
    kept next to the package so every peer container sees the same files.
    """
    env = os.environ.get("CUTOVER_RUNTIME_ROOT")
    if env:
        return Path(env)
    return PACKAGE_DIR / ".runtime"


@dataclass(frozen=True)
class LabConfig:
    old_host: str
    new_host: str
    old_port: int = 5432
    new_port: int = 5432
    user: str = "lab"
    password: str = "lab"
    db: str = "lab"
    experiment: str = "solo"
    runtime_dir: Path = field(default_factory=lambda: _runtime_root() / "solo")
    token_secret: bytes = b"cutover-lab-default-secret"
    batch_size: int = 512
    seed_rows: int = 12_000
    memprobe_rows: int = 100_000
    old_phase_seconds: float = 16.0
    new_phase_seconds: float = 22.0
    old_band: int = 1_000_000
    new_band: int = 2_000_000
    sort_modulus: int = 12

    def dsn(self, generation: str) -> str:
        host = self.old_host if generation == "old" else self.new_host
        port = self.old_port if generation == "old" else self.new_port
        return (
            f"host={host} port={port} user={self.user} "
            f"password={self.password} dbname={self.db}"
        )

    def url(self, generation: str) -> str:
        host = self.old_host if generation == "old" else self.new_host
        port = self.old_port if generation == "old" else self.new_port
        return (
            f"postgresql+psycopg://{self.user}:{self.password}"
            f"@{host}:{port}/{self.db}"
        )

    def view_file(self, view_id: str) -> Path:
        return self.runtime_dir / "views" / f"{view_id}.json"

    def token_path(self, name: str) -> Path:
        return self.runtime_dir / "tokens" / name

    def part_path(self, name: str) -> Path:
        return self.runtime_dir / "parts" / name

    def flag(self, name: str) -> Path:
        return self.runtime_dir / name

    def ensure_dirs(self) -> None:
        for sub in ("views", "tokens", "parts", "logs"):
            (self.runtime_dir / sub).mkdir(parents=True, exist_ok=True)


def load_config(runtime_override: str | None = None) -> LabConfig:
    experiment = os.environ.get("LAB_EXPERIMENT", "solo")
    runtime_root = _runtime_root()
    runtime_dir = Path(runtime_override) if runtime_override else runtime_root / experiment
    secret = os.environ.get("CUTOVER_TOKEN_SECRET", "cutover-lab-default-secret")
    cfg = LabConfig(
        old_host=os.environ.get("LAB_OLD_HOST", "old"),
        new_host=os.environ.get("LAB_NEW_HOST", "new"),
        old_port=int(os.environ.get("LAB_OLD_PORT", "5432")),
        new_port=int(os.environ.get("LAB_NEW_PORT", "5432")),
        user=os.environ.get("LAB_USER", "lab"),
        password=os.environ.get("LAB_PASSWORD", "lab"),
        db=os.environ.get("LAB_DB", "lab"),
        experiment=experiment,
        runtime_dir=runtime_dir,
        token_secret=secret.encode("utf-8"),
    )
    cfg.ensure_dirs()
    return cfg
