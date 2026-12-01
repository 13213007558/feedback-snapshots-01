"""a001_alpha: branch A step 1 - create the alpha_widget table."""

revision = "a001_alpha"
down_revision = "0001_base"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.create_table(
        "alpha_widget",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("alpha_widget")
