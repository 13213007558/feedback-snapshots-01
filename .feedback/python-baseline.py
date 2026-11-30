"""Run the development baseline and archive the editable builder's generated license."""
from pathlib import Path
import subprocess
import sys

license_path = Path("LICENSE")
if license_path.exists() or license_path.is_symlink():
    tracked = subprocess.check_output(["git", "ls-files", "--", "LICENSE"], text=True)
    if tracked or license_path.is_symlink() or not license_path.is_file():
        raise SystemExit("Unexpected LICENSE path")
    title = license_path.read_text(encoding="utf-8").splitlines()[0]
    if title not in {"Apache License", "MIT License"}:
        raise SystemExit("Unexpected editable-build license")
    generated = subprocess.check_output(
        ["git", "rev-parse", "--git-path", "feedback-generated-license"], text=True
    ).strip()
    license_path.replace(generated)

raise SystemExit(subprocess.call([sys.executable, *sys.argv[1:]]))
