"""m0001_merge: merge alpha branch (a002_alpha) with beta branch (b001_beta).

The merge point itself records a merged-state table, so the merge revision
has an observable state change that an approval set must cover together
with both branch tips it depends on.
"""

revision = "m0001_merge"
down_revision = ("a002_alpha", "b001_beta")
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.create_table(
        "merge_ledger",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alpha_rev", sa.String(length=32), nullable=False),
        sa.Column("beta_rev", sa.String(length=32), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("merge_ledger")
