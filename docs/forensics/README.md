# virtualenv shared-cache migration forensics

A small, repeatable record for the question: after a shared-cache migration, which
environments still read the old directory, which were copied, and which calls stopped
working when permissions changed?

Everything is built under `TMPDIR`; the checkout and `~/.cache/virtualenv` are never
touched. The probe is `cache_migration_forensics.py` in this directory.

## Reproduce

From the checkout root, using the development interpreter that has this package installed:

```sh
.venv/bin/python docs/forensics/cache_migration_forensics.py \
  --root "$TMPDIR/cache-migration-forensics" \
  --json "$TMPDIR/cache-migration-forensics.jsonl" \
  > "$TMPDIR/cache-migration-forensics.log" 2>&1
```

The script exits non-zero if any expected outcome is not observed. Use `--head
"$TMPDIR/cache-migration-forensics"` to survey a fixture left by an earlier run without
writing to it, and `--root` without `--json` to get console-only output. `--root` must be
a dedicated directory named `cache-migration-forensics*` inside `TMPDIR`; the probe
deletes and rebuilds it.

No network access is needed: the seed packages come from the bundled wheels
(`--no-download`, `PIP_NO_INDEX=1`).

## What the fixture contains

- `legacy-store/` — the real old cache directory, holding `virtualenv.ini` plus both
  `CopyPipInstall` and `SymlinkPipInstall` seed images.
- `old-data` — a **relative** symlink `old-data -> legacy-store`, the alias the
  migration sees as the legacy data dir.
- `copy-env/` — seeded with `CopyPipInstall` against `old-data` **before** the migration.
- `link-env/` — seeded with `SymlinkPipInstall` against `old-data` **before** the
  migration.
- `new-link-env/` — seeded with `SymlinkPipInstall` **after** the migration, when the
  legacy data dir is a symlink and the cache dir is `new-cache/`.
- `new-cache/` — the migrated cache; `virtualenv.ini` stays in `legacy-store/`, the
  cache entries are copied.
- `rollback-data/` + `rollback-data/Cache/` — a nested migration whose second move and
  rollback are injected to fail.
## Observed record (one run)

```
before migration copy-env/bin/python -m pip --version -> 0 pip 26.3 ...
before migration link-env/bin/python -m pip --version -> 0 pip 26.3 ...
migration completed, marker absent, sample SHA-256=936a248e...
after migration new-link-env/bin/python -m pip --version -> 0 pip 26.3 ...
legacy-store mode 0700 -> 0600, effective uid=501
direct read of old-linked seed file -> PermissionError errno=13
old traversal blocked link-env/bin/python -c print('interpreter starts') -> 0 interpreter starts
old traversal blocked link-env/bin/python -m pip --version -> 1 No module named pip
old traversal blocked copy-env/bin/python -m pip --version -> 0 pip 26.3 ...
old traversal blocked new-link-env/bin/python -m pip --version -> 0 pip 26.3 ...
old traversal restored link-env/bin/python -m pip --version -> 0 pip 26.3 ...
old alias isolated link-env/bin/python -m pip --version -> 0 pip 26.3 ...
legacy-store pathname isolated link-env/bin/python -m pip --version -> 1 No module named pip
legacy-store pathname isolated copy-env/bin/python -m pip --version -> 0 pip 26.3 ...
legacy-store pathname isolated new-link-env/bin/python -m pip --version -> 0 pip 26.3 ...
```

## How to read the states

Use `readlink` (the link text), `os.lstat`/`os.stat` (the file identity behind the link),
`os.path.samefile`, and the mode of the directory the link actually resolves through.

| Observation | Meaning |
| --- | --- |
| `readlink` resolves under `legacy-store/`; `samefile` with old image | still depends on old directory |
| `readlink` resolves under `new-cache/`; `samefile` with the copied image | migration succeeded for that environment |
| installed file is regular, inode differs, SHA-256 equal | copied install; content match is not ownership |
| old alias removed but `readlink`/`samefile` unchanged | the link stores the resolved backing path, not the alias |
| `lstat` differs but `stat`/`samefile` match | link node recreated, target unchanged |
| mode lacks traverse and only the old-linked env fails | permission evidence isolates the old directory |
| marker present, entries split old/new, old dir selected on retry | partial rollback; migration not complete |

### Migration succeeded (copied, new links)

- `new-cache/` holds the seed images; `legacy-store/` still holds the original and its
  `virtualenv.ini`.
- `link-env`'s `site-packages/pip` still has the **same link text** and the **same
  `lstat`/`stat` identity** as before the migration; its `__init__.py` is `samefile` as
  the old image.
- `new-link-env`'s link text is an absolute path under `new-cache/`, and its
  `__init__.py` is `samefile` only with the copy under `new-cache/`.
- `copy-env`'s installed `pip/__init__.py` is a regular file with a **different inode**
  from the cache image; equal SHA-256 only proves the content, not ownership.
- Removing or hiding `old-data` alone changes nothing: links store the resolved
  `legacy-store` path, not the alias.

### Still depends on the old directory

- A link's `readlink` points into `legacy-store/` (or any path that resolves there)
  after the migration.
- Hiding `legacy-store/` makes `link-env`'s `site-packages/pip` a dangling symlink
  (`exists() == False`) and `python -m pip --version` exits 1 with `No module named pip`,
  while `copy-env` and `new-link-env` keep exiting 0.
- A directory mode without execute/traverse permission (e.g. `0700 -> 0600`) is enough
  to break it: the interpreter still starts, a direct `read_bytes()` raises
  `PermissionError` (errno 13), and `pip` exits 1; restoring the mode makes `pip` pass
  again. This is the permission evidence that ties the failing call to the old directory.

### Partial rollback

- `rollback-data/` and `rollback-data/Cache/` each keep one `.txt` entry (the first move
  succeeded, the second move and its rollback were denied).
- Each surviving entry keeps its **original lstat/stat identity and mode** (`0640`); it is
  the same file, not a copy.
- `rollback-data/.virtualenv-migration-incomplete` is still present, and
  `make_app_data(None, ...)` returns the old directory on both the first call and the
  retry.
- So: a mixed old/new layout plus the marker means the migration is incomplete; the
  process intentionally keeps using the old location until a later run can finish or
  roll back.

## Caveats

- The probe runs as the current (non-root) user; the `0600` directory test relies on
  that. As root, the permission denial does not happen.
- The link text is absolute in this run (virtualenv stores the resolved image path).
  If your environment stores relative link text, `readlink` alone can look correct while
  the target is missing; always check `lstat`/`stat`/`samefile` as well.
- The partial-rollback section deliberately injects `PermissionError` through
  `migration.shutil.move`; it proves the bookkeeping the code leaves behind, not an
  operating-system-level failure.
