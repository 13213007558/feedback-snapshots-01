"""0001_base: create the shared base_info table (baseline state)."""

revision = "0001_base"
down_revision = None
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.create_table(
        "base_info",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("label", sa.String(length=64), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("base_info")
