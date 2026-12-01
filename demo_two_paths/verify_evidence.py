"""Compare the offline-SQL and online-DB credentials of one migration.

The check is deliberately category-level: it asserts the two paths record the
same ordered operation categories and the same fingerprint, and that the
online database evidence exposes a transaction ``COMMIT`` for every revision.
No business values or connection strings are inspected.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys

from migration_audit import AUDIT_TABLE

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_DIR = os.path.join(BASE_DIR, "evidence")


def _load(name: str) -> dict:
    with open(os.path.join(EVIDENCE_DIR, name), encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    offline = _load("offline_credential.json")
    online = _load("online_credential.json")

    failures: list[str] = []

    if offline["operation_categories"] != online["operation_categories"]:
        failures.append("operation categories differ between the two paths")
    if offline["fingerprint"] != online["fingerprint"]:
        failures.append("fingerprints differ between the two paths")

    offline_revisions = [
        revision["revision"] for revision in offline["revisions"]
    ]
    online_revisions = [
        revision["revision"] for revision in online["revisions"]
    ]
    if offline_revisions != online_revisions:
        failures.append("applied revision sequences differ")

    conn = sqlite3.connect(os.path.join(BASE_DIR, "app.db"))
    rows = conn.execute(
        f"""
        SELECT revision, event
          FROM {AUDIT_TABLE}
         WHERE phase = 'transaction'
         ORDER BY id
        """
    ).fetchall()
    commits = [revision for revision, event in rows if event == "COMMIT"]
    if sorted(commits) != sorted(online_revisions):
        failures.append("each applied revision must have a recorded COMMIT")

    db_fingerprints = {
        row[0]
        for row in conn.execute(
            f"SELECT DISTINCT fingerprint FROM {AUDIT_TABLE}"
        ).fetchall()
    }
    if db_fingerprints != {online["fingerprint"]}:
        failures.append(
            "database evidence fingerprint is not internally consistent"
        )

    # The commit of a revision must be the last recorded event for it, proving
    # the schema changes were already durable when the COMMIT row was written.
    timeline = conn.execute(
        f"""
        SELECT revision, phase, event
          FROM {AUDIT_TABLE}
         ORDER BY id
        """
    ).fetchall()
    last_event_by_revision: dict[str, str] = {}
    for revision, _phase, event in timeline:
        last_event_by_revision[revision] = event
    for revision in online_revisions:
        if last_event_by_revision.get(revision) != "COMMIT":
            failures.append(
                f"revision {revision} does not end on a COMMIT event"
            )

    print("offline categories:", offline["operation_categories"])
    print("online  categories:", online["operation_categories"])
    print("shared fingerprint :", offline["fingerprint"])
    print("revisions          :", " -> ".join(online_revisions))
    print("commits per revision:", commits)

    if failures:
        for failure in failures:
            print("FAIL:", failure)
        return 1
    print("PASS: offline SQL and online DB evidence are comparable.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
