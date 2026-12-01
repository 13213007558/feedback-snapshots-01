"""b001_beta: branch B step 1 - create the beta_widget table."""

revision = "b001_beta"
down_revision = "0001_base"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.create_table(
        "beta_widget",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("code", sa.String(length=32), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("beta_widget")
