"""SQL schema for the reservation service.

Concurrency guarantees are enforced in the database, not just in application
code, so they hold across every writer and across a database cutover:

* ``reservations_pkey`` makes a reservation number globally unique, so a
  retried request can never create a second row (and therefore never occupy a
  second time slot).
* ``reservations_slot_occupied_ux`` is a *partial* unique index covering only
  confirmed rows. It enforces "at most one confirmed occupant per slot" while
  still allowing in-doubt ``pending`` rows to exist until recovery resolves
  them.
* ``receipts_pkey`` keeps exactly one receipt per reservation number so the
  two categories of client feedback can never be written over each other.
"""

from __future__ import annotations

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS reservations (
    reservation_id   text        PRIMARY KEY,
    resource_id      text        NOT NULL,
    slot_start       timestamptz NOT NULL,
    slot_end         timestamptz NOT NULL,
    state            text        NOT NULL,
    source_db        text        NOT NULL DEFAULT 'current',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    attempts         integer     NOT NULL DEFAULT 1,
    last_error       text
);

-- The single source of truth for "a slot is occupied". Only confirmed rows
-- count; pending/in-doubt and rejected rows do not block the slot.
CREATE UNIQUE INDEX IF NOT EXISTS reservations_slot_occupied_ux
    ON reservations (resource_id, slot_start)
    WHERE state IN ('confirmed', 'recovered_confirmed');

-- Fast lookup of everything still awaiting a commit decision.
CREATE INDEX IF NOT EXISTS reservations_pending_idx
    ON reservations (updated_at)
    WHERE state = 'pending';

CREATE TABLE IF NOT EXISTS receipts (
    reservation_id   text        PRIMARY KEY
        REFERENCES reservations (reservation_id),
    outcome          text        NOT NULL,
    message          text        NOT NULL,
    owner_reservation text,
    attempt          integer     NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);
"""

# pg_advisory_xact_lock takes a bigint; hashtext derives a stable key from the
# reservation id so concurrent writers of the same reservation serialise while
# writers of different reservations use different keys and never block.
ADVISORY_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext($1))"
