"""Schema for the device inventory, identical on every authority.

The inventory allows a transaction to insert the related items
(``device_item``) before the parent registration (``device_batch``).  The
foreign key is therefore declared ``DEFERRABLE INITIALLY DEFERRED``: a
transaction may hold provisional child rows while it runs, but the constraint
is enforced at commit time.  A batch that never registers its parent is
rejected by the commit and leaves nothing visible behind.

The same SQL is applied to both the old and the new authority so that each
side is independently authoritative for the data it has committed.
"""

from __future__ import annotations

import os

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS device_batch (
    batch_id     bigint PRIMARY KEY,
    customer_id  bigint NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT now(),
    item_count   integer NOT NULL CHECK (item_count >= 0)
);

CREATE TABLE IF NOT EXISTS device_item (
    seq          bigint GENERATED ALWAYS AS IDENTITY,
    batch_id     bigint NOT NULL,
    line_no      integer NOT NULL,
    payload      text NOT NULL,
    CONSTRAINT device_item_pkey PRIMARY KEY (batch_id, line_no),
    -- Deferred: children may be written before the parent inside one
    -- transaction, but the parent must exist before the transaction commits.
    CONSTRAINT device_item_batch_fkey
        FOREIGN KEY (batch_id)
        REFERENCES device_batch (batch_id)
        DEFERRABLE INITIALLY DEFERRED
);

-- Idempotency ledger: one row per batch attempt on each authority.  A
-- 'committed' row is inserted in the same transaction as the batch and only
-- becomes visible if that transaction commits, so it is an exact commit
-- marker and is never overwritten.  A 'rejected' row is an audit trail left
-- by a rolled-back attempt; a later, valid attempt for the same batch id may
-- supersede it.
CREATE TABLE IF NOT EXISTS batch_ledger (
    batch_id     bigint PRIMARY KEY,
    outcome      text NOT NULL CHECK (outcome IN ('committed', 'rejected')),
    item_count   integer NOT NULL,
    recorded_at  timestamptz NOT NULL DEFAULT now()
);
"""


def dsn_for(host: str, port: int, user: str, password: str, dbname: str) -> str:
    """Build a libpq connection string from explicit parts."""
    return (
        f"host={host} port={port} user={user} "
        f"password={password} dbname={dbname}"
    )


def dsn_from_env(label: str) -> str:
    """Build a DSN for ``OLD``/``NEW`` from the lab environment variables."""
    label = label.upper()
    return dsn_for(
        host=os.environ[f"LAB_{label}_HOST"],
        port=int(os.environ[f"LAB_{label}_PORT"]),
        user=os.environ["LAB_USER"],
        password=os.environ["LAB_PASSWORD"],
        dbname=os.environ["LAB_DB"],
    )


DSN_FROM_ENV = dsn_from_env
