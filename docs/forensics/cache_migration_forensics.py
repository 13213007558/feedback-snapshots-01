"""Confined, repeatable forensic probe for a virtualenv app-data cache migration.

Every fixture is created under TMPDIR (or --root), never in the checkout or the user's
home cache.  The probe builds three environments against one legacy cache:

* ``copy-env``     seeded with ``CopyPipInstall`` before the migration;
* ``link-env``     seeded with ``SymlinkPipInstall`` before the migration;
* ``new-link-env`` seeded with ``SymlinkPipInstall`` after the migration.

It then records, for each of them, the link text, the relative path, the lstat/stat
identity, the mode/owner, the SHA-256 of the seed file, and the exit status of
``python -m pip --version``.  A final section injects a failure during a migration whose
``new`` directory is nested inside ``old`` and shows the mixed old/new layout that a
partial rollback leaves behind.

Run with the checkout's interpreter (virtualenv must be importable from it)::

    .venv/bin/python docs/forensics/cache_migration_forensics.py --root "$TMPDIR/cache-migration-forensics"

The command is idempotent: it removes and rebuilds only the directory given by --root.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import DEFAULT, patch

from virtualenv import cli_run
from virtualenv.app_data import make_app_data
from virtualenv.app_data import cache_migration as migration

# An environment without a configured package index: seed packages come from the bundled
# wheels, so the probe never touches the network.
BASE_ENV = {"PATH": os.defpath, "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INDEX": "1"}

RECORDS: list[dict[str, object]] = []


def record(kind: str, **fields: object) -> None:
    RECORDS.append({"kind": kind, **fields})


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def identity(path: Path, *, follow: bool = True) -> list[int]:
    info = path.stat() if follow else path.lstat()
    return [info.st_dev, info.st_ino]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def link_text(path: Path) -> str | None:
    return os.readlink(path) if path.is_symlink() else None


def describe(root: Path, label: str, path: Path) -> dict[str, object]:
    """Describe one filesystem node relative to the fixture root."""
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)
    row = {
        "label": label,
        "path": rel,
        "exists": path.exists(),
        "is_symlink": path.is_symlink(),
        "link": link_text(path),
        "lstat": identity(path, follow=False),
        "stat": identity(path, follow=True) if path.exists() else None,
        "mode": f"{mode(path):04o}" if path.exists() else None,
        "gid": path.stat().st_gid if path.exists() else None,
    }
    record("node", **row)
    print(
        f"{rel:<52} link={row['link']!r:<60} lstat={row['lstat']} "
        f"stat={row['stat']} mode={row['mode']} gid={row['gid']}"
    )
    return row


def create(root: Path, name: str, cache: str | None = None, *, symlink: bool = False):
    args = ["-q", "--no-download", "--no-periodic-update", "-p", sys._base_executable]
    if cache is not None:
        args.extend(["--app-data", str(cache)])
    if symlink:
        args.append("--symlink-app-data")
    env = {**BASE_ENV, "VIRTUALENV_CONFIG_FILE": str(root / "unused.ini"), "TMPDIR": str(root)}
    creator = cli_run([*args, str(root / name)], env=env).creator
    record("environment", name=name, dest=str(creator.dest), cache=cache, symlink=symlink, exe=str(creator.exe))
    return creator


def call(root: Path, creator, label: str, argv: list[str], expected: int) -> str:
    result = subprocess.run(
        [creator.exe, "-I", "-B", *argv],
        cwd=root,
        env=BASE_ENV,
        text=True,
        capture_output=True,
        check=False,
    )
    combined = (result.stdout + result.stderr).strip().replace(str(root) + os.sep, "")
    record(
        "run",
        label=label,
        env=creator.dest.name,
        argv=argv,
        rc=result.returncode,
        expected=expected,
        output=combined,
    )
    print(f"{label} {creator.dest.name}/bin/python {' '.join(argv)} -> {result.returncode} {combined}")
    assert result.returncode == expected, f"{label}: expected {expected}, got {result.returncode}: {combined}"
    return combined


def compare_seed_environments(root: Path) -> None:
    """Build the fixture, run the real migration, and compare the three environments."""
    print("\n== fixture: relative alias, legacy backing store, copy and link environments ==")
    backing = root / "legacy-store"
    backing.mkdir(mode=0o750)
    (backing / "virtualenv.ini").write_text("[virtualenv]\n", encoding="utf-8")
    old, new = root / "old-data", root / "new-cache"
    # The alias under inspection is a *relative* symlink; the link text stored in the
    # environments will nevertheless be the absolute resolved backing path.
    old.symlink_to("legacy-store", target_is_directory=True)

    copied = create(root, "copy-env", old)
    linked = create(root, "link-env", old, symlink=True)

    copy_pkg = copied.purelib / "pip"
    link_pkg = linked.purelib / "pip"
    assert not copy_pkg.is_symlink(), "copy-env must own regular pip files"
    assert link_pkg.is_symlink(), "link-env must symlink pip from the cache"
    raw_target = Path(os.readlink(link_pkg))
    assert raw_target.is_absolute() and raw_target.is_relative_to(backing)
    old_file = raw_target / "__init__.py"
    copy_file = copy_pkg / "__init__.py"
    link_file = link_pkg / "__init__.py"
    copy_cache_file, = old.glob("wheel/*/image/*/CopyPipInstall/*/pip/__init__.py")

    print("\n== before migration: copy owns its file, link resolves into legacy-store ==")
    for label, path in (
        ("alias old-data (relative link)", old),
        ("legacy backing store", backing),
        ("copy cache image pip/__init__.py", copy_cache_file),
        ("copy-env installed pip/__init__.py", copy_file),
        ("link-env site-packages/pip", link_pkg),
        ("link-env resolved target pip/__init__.py", old_file),
    ):
        describe(root, label, path)
    record("samefile", pair=["copy-file", "copy-cache-file"], same=copy_file.samefile(copy_cache_file))
    record("samefile", pair=["link-file", "link-target"], same=link_file.samefile(old_file))
    record(
        "sha256",
        copy_file=digest(copy_file),
        link_file=digest(link_file),
        copy_cache=digest(copy_cache_file),
        equal=digest(copy_file) == digest(link_file) == digest(copy_cache_file),
    )

    pip = ["-m", "pip", "--version"]
    for env, label in ((copied, "before"), (linked, "before")):
        call(root, env, f"{label} migration", pip, 0)

    print("\n== real migration: old-data (relative link) -> new-cache, config kept in old ==")
    with (
        patch.object(migration, "user_data_dir", return_value=str(old)),
        patch.object(migration, "user_cache_dir", return_value=str(new)),
    ):
        fresh = create(root, "new-link-env", symlink=True)

    new_file = new / old_file.relative_to(backing)
    fresh_pkg = fresh.purelib / "pip"
    record(
        "migration",
        marker_present=(new / migration._MIGRATION_MARKER).exists(),
        config_kept_in_old=(old / "virtualenv.ini").is_file(),
        config_copied_to_new=(new / "virtualenv.ini").exists(),
        old_alias_kept=os.path.islink(old),
        copied_entries=sorted(p.name for p in new.iterdir()),
    )
    assert not (new / migration._MIGRATION_MARKER).exists()
    assert (old / "virtualenv.ini").is_file() and not (new / "virtualenv.ini").exists()
    assert not new_file.samefile(old_file), "migration must copy the cache, not move the backing file"
    assert mode(new_file) == mode(old_file), "copy must preserve mode"
    assert digest(new_file) == digest(old_file) == digest(link_file) == digest(copy_file)
    assert Path(os.readlink(link_pkg)) == raw_target and link_file.samefile(old_file), (
        "old link must stay on old backing"
    )
    assert Path(os.readlink(fresh_pkg)).is_relative_to(new), "new link must point into new cache"
    assert (fresh_pkg / "__init__.py").samefile(new_file)

    print("\n== after migration: copied old cache, new links, old link untouched ==")
    for label, path in (
        ("legacy backing store", backing),
        ("migrated cache copy pip/__init__.py", new_file),
        ("new-link-env site-packages/pip", fresh_pkg),
        ("old-data alias (unchanged)", old),
        ("link-env site-packages/pip (unchanged)", link_pkg),
    ):
        describe(root, label, path)
    print(f"migration completed, marker absent, sample SHA-256={digest(new_file)}")
    call(root, fresh, "after migration", pip, 0)

    print("\n== permission: remove traversal from the legacy backing store only ==")
    old_mode = mode(backing)
    backing.chmod(0o600)
    record("chmod", path=str(backing), before=f"{old_mode:04o}", after="0600", euid=os.geteuid())
    print(f"legacy-store mode {old_mode:04o} -> {mode(backing):04o}, effective uid={os.geteuid()}")
    try:
        try:
            old_file.read_bytes()
        except PermissionError as exception:
            record("direct-read", path=str(old_file), result="permission-denied", errno=exception.errno)
            print(f"direct read of old-linked seed file -> PermissionError errno={exception.errno}")
        else:
            raise AssertionError("expected denied traversal through the legacy backing store")
        # Startup is unaffected: only imports that must traverse the old directory fail.
        call(root, linked, "old traversal blocked", ["-c", "print('interpreter starts')"], 0)
        call(root, linked, "old traversal blocked", pip, 1)
        for env in (copied, fresh):
            call(root, env, "old traversal blocked", pip, 0)
    finally:
        backing.chmod(old_mode)
    call(root, linked, "old traversal restored", pip, 0)

    print("\n== directory change: remove the old-data alias, then hide the backing store ==")
    hidden = root / "old-data-hidden"
    old.rename(hidden)
    try:
        record("alias-removed", exists=old.exists(), link_still_samefile=link_file.samefile(old_file))
        assert not old.exists() and link_file.samefile(old_file)
        call(root, linked, "old alias isolated", pip, 0)
        for env in (copied, fresh):
            call(root, env, "old alias isolated", pip, 0)
    finally:
        hidden.rename(old)

    backing_hidden = root / "legacy-store-hidden"
    backing.rename(backing_hidden)
    try:
        record(
            "backing-removed",
            link_is_symlink=link_pkg.is_symlink(),
            link_resolves=link_pkg.exists(),
            new_copy_is_file=new_file.is_file(),
        )
        assert link_pkg.is_symlink() and not link_pkg.exists() and new_file.is_file()
        call(root, linked, "legacy-store pathname isolated", pip, 1)
        for env in (copied, fresh):
            call(root, env, "legacy-store pathname isolated", pip, 0)
    finally:
        backing_hidden.rename(backing)
    call(root, linked, "legacy-store pathname restored", pip, 0)


def observe_partial_rollback(root: Path) -> None:
    """Make the second move and its rollback fail, leaving a mixed old/new layout."""
    print("\n== partial rollback: one entry moved, second move and rollback denied ==")
    old = root / "rollback-data"
    old.mkdir()
    new = old / "Cache"
    entries = {name: old / name for name in ("one.txt", "two.txt")}
    for name, path in entries.items():
        path.write_text(name, encoding="utf-8")
        path.chmod(0o640)
    before = {name: identity(path) for name, path in entries.items()}
    record("rollback-before", identities=before, modes={name: f"{mode(p):04o}" for name, p in entries.items()})

    with (
        patch.object(migration, "user_data_dir", return_value=str(old)),
        patch.object(migration, "user_cache_dir", return_value=str(new)),
    ):
        with patch.object(
            migration.shutil,
            "move",
            wraps=shutil.move,
            side_effect=[DEFAULT, PermissionError("injected move denial"), PermissionError("injected rollback denial")],
        ) as moves:
            selected_first = str(make_app_data(None, read_only=False, env={}))
        call_count = moves.call_count
        selected_retry = str(make_app_data(None, read_only=False, env={}))

    old_files, new_files = list(old.glob("*.txt")), list(new.glob("*.txt"))
    record(
        "rollback-after",
        shutil_move_calls=call_count,
        selected_first=selected_first,
        selected_retry=selected_retry,
        marker_present=(old / migration._MIGRATION_MARKER).exists(),
        old_entries=sorted(p.name for p in old_files),
        new_entries=sorted(p.name for p in new_files),
    )
    assert selected_first == selected_retry == str(old)
    assert call_count == 3
    assert len(old_files) == len(new_files) == 1
    assert {p.name for p in old_files + new_files} == set(entries)
    assert (old / migration._MIGRATION_MARKER).exists()
    print("partial rollback: first move succeeded, second move and rollback raised injected PermissionError")
    print(f"selected {Path(selected_first).name} on initial call and retry; incomplete marker remains")
    for path in old_files + new_files:
        assert identity(path) == before[path.name] and mode(path) == 0o640
        describe(root, f"rollback leftover {path.name}", path)


def head(root: Path) -> int:
    """Read an existing fixture without writing to it (for triaging a site left by an earlier run)."""
    print(f"existing fixture root: {root} (read-only survey)")
    for env in sorted(root.glob("*/bin/python")) + sorted(root.glob("*/env/bin/python")):
        print(f"environment: {env.relative_to(root).parent.parent}")
    for name in ("old-data", "legacy-store", "new-cache"):
        node = root / name
        if node.exists():
            describe(root, name, node)
    for marker in sorted(root.rglob(migration._MIGRATION_MARKER)):
        record("marker", path=str(marker.relative_to(root)))
        print(f"incomplete marker: {marker.relative_to(root)}")
    print("seed links (site-packages symlinks only):")
    for link in sorted(root.rglob("*/site-packages/*")):
        if link.is_symlink():
            describe(root, f"seed link {link.parent.parent.parent.parent.name}", link)
    print("loose entries left by a rollback:")
    for pattern in ("*.txt", "rollback-data/*.txt", "rollback-data/Cache/*.txt"):
        for path in sorted(root.glob(pattern)):
            describe(root, f"loose entry {path.name}", path)
    print("\nHEAD SURVEY COMPLETE")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--head",
        type=Path,
        default=None,
        metavar="ROOT",
        help="survey an existing fixture root without writing to it",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="fixture root (default: a fresh directory under TMPDIR, removed afterwards)",
    )
    parser.add_argument("--json", type=Path, default=None, help="write the collected records as JSON lines here")
    args = parser.parse_args()

    if args.head is not None:
        return head(args.head.resolve())

    if args.root is None:
        sandbox_tmp = os.environ.get("TMPDIR")
        if not sandbox_tmp:
            raise SystemExit("TMPDIR is not set; pass --root explicitly")
        with TemporaryDirectory(prefix="cache-migration-forensics-", dir=sandbox_tmp) as temporary:
            root = Path(temporary)
            return run(root, args.json)

    root = args.root.resolve()
    # The probe deletes and rebuilds --root, so only accept a dedicated directory inside TMPDIR.
    sandbox_tmp = Path(os.environ.get("TMPDIR", "")).resolve()
    if sandbox_tmp == Path(".") or not root.is_relative_to(sandbox_tmp) or root == sandbox_tmp:
        raise SystemExit(f"refusing to use {root}: --root must be a directory inside TMPDIR ({sandbox_tmp})")
    if not root.name.startswith("cache-migration-forensics"):
        raise SystemExit(f"refusing to delete {root}: the directory name must start with cache-migration-forensics")
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, mode=0o700)
    return run(root, args.json)


def run(root: Path, json_out: Path | None) -> int:
    os.environ["TMPDIR"] = str(root)
    print(f"fixture root: {root}")
    print(f"interpreter: {sys.executable}")
    compare_seed_environments(root)
    observe_partial_rollback(root)
    if json_out is not None:
        json_out.write_text("\n".join(json.dumps(item, default=str) for item in RECORDS) + "\n", encoding="utf-8")
        print(f"\nrecords written to {json_out}")
    print("\nPROBE COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
