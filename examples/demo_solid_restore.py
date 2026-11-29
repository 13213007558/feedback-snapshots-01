"""End-to-end demonstration and self-check for selective solid restore.

It builds a small local solid 7z archive, restores only the allow-listed
members in a background thread, and then cross-checks four things:

1. The public progress callback mentions allow-listed members only.
2. The destination directory contains exactly the restored entries.
3. The final progress reports every requested file as fully complete and the
   completed event is set only after the files are verified on disk.
4. The privileged diagnostic log exists, is owner-only readable, records solid
   traversals, and contains no neighbor names or sizes; the public side never
   saw them either.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import py7zr  # noqa: E402

from examples.selective_restore import BackgroundRestore  # noqa: E402


# A distinctive secret embedded in the non-selected neighbor so any accidental
# leak into public artifacts is trivially detectable.
SECRET_NAME = "secret_neighbor_record.txt"
SECRET_BODY = b"TOPSECRET-NEIGHBOR-CONTENT-4242" * 8
ALLOWED = ["public/alpha.txt", "public/gamma.txt"]
MEMBERS = {
    "public/alpha.txt": b"alpha content " * 64,
    SECRET_NAME: SECRET_BODY,
    "public/gamma.txt": b"gamma content " * 32,
    "public/delta.txt": b"delta content " * 16,
}


def build_solid_archive(workdir: pathlib.Path) -> pathlib.Path:
    src = workdir / "src"
    archive_path = workdir / "bundle.7z"
    # Write each member with an explicit relative arcname so the stored names
    # match the allow-list exactly (writeall() would embed the source path).
    with py7zr.SevenZipFile(archive_path, mode="w") as archive:
        for name, body in MEMBERS.items():
            target = src / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
            archive.write(target, arcname=name)
    with py7zr.SevenZipFile(archive_path, mode="r") as archive:
        assert archive._is_solid(), "test fixture must be a solid archive"
    return archive_path


def main() -> int:
    report: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="solid-restore-") as tmp:
        workdir = pathlib.Path(tmp)
        archive_path = build_solid_archive(workdir)
        dest = workdir / "restored"
        diag_log = workdir / "diagnostics" / "solid.log"

        job = BackgroundRestore(archive_path, dest, ALLOWED, diagnostic_log=diag_log).start()
        completed = job.wait(timeout=60)
        progress = job.progress

        # 1. Public channel must mention only allow-listed names.
        public_names = set(progress.started) | set(progress.finished_files)
        secret_leak_public = SECRET_NAME in public_names or "delta.txt" in public_names
        public_blob = json.dumps(
            {
                "started": progress.started,
                "finished": progress.finished_files,
                "written": progress.written_bytes,
            }
        )
        secret_bytes_leak = b"TOPSECRET" in public_blob.encode() or SECRET_NAME in public_blob

        # 2. Destination contains exactly the selected files (plus parent dirs).
        on_disk = sorted(
            str(path.relative_to(dest))
            for path in dest.rglob("*")
            if path.is_file()
        )
        expected_on_disk = sorted(ALLOWED)
        contents_ok = all((dest / name).read_bytes() == MEMBERS[name] for name in ALLOWED)
        neighbor_on_disk = (dest / SECRET_NAME).exists() or (dest / "public/delta.txt").exists()

        # 3. Completion semantics.
        all_complete = progress.finished and completed and progress.completed_count == len(ALLOWED)
        fraction = progress.fraction

        # 4. Privileged diagnostic trail.
        diag_text = diag_log.read_text(encoding="utf-8")
        mode = stat.S_IMODE(diag_log.stat().st_mode)
        diag_is_owner_only = mode == 0o600
        diag_has_traversal = "solid-traversal" in diag_text
        diag_redacted = (
            SECRET_NAME not in diag_text
            and "delta.txt" not in diag_text
            and str(len(SECRET_BODY)) not in diag_text
            and "TOPSECRET" not in diag_text
        )

        report = {
            "archive_is_solid": True,
            "allowed": ALLOWED,
            "public_started": progress.started,
            "public_finished": progress.finished_files,
            "public_written_bytes": progress.written_bytes,
            "fraction": fraction,
            "finished_flag": progress.finished,
            "completed_event_set": completed,
            "error": repr(progress.error) if progress.error is not None else None,
            "files_on_disk": on_disk,
            "contents_match_source": contents_ok,
            "neighbor_restored": neighbor_on_disk,
            "secret_leaked_to_public": secret_leak_public or secret_bytes_leak,
            "diagnostic_log_mode": oct(mode),
            "diagnostic_owner_only": diag_is_owner_only,
            "diagnostic_records_traversal": diag_has_traversal,
            "diagnostic_redacted": diag_redacted,
        }

        print(json.dumps(report, indent=2, ensure_ascii=False))
        print("\n--- privileged diagnostic log (redacted names/sizes) ---")
        print(diag_text.rstrip())

        checks = [
            all_complete,
            fraction == 1.0,
            public_names == set(ALLOWED),
            not (secret_leak_public or secret_bytes_leak),
            on_disk == expected_on_disk,
            contents_ok,
            not neighbor_on_disk,
            diag_is_owner_only,
            diag_has_traversal,
            diag_redacted,
            progress.error is None,
        ]
        ok = all(checks)
        print("\nRESULT:", "PASS" if ok else "FAIL")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
