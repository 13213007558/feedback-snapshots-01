"""a002_alpha: branch A step 2 - add alpha_widget.note column."""

revision = "a002_alpha"
down_revision = "a001_alpha"
branch_labels = None
depends_on = None

import sqlalchemy as sa

from alembic import op


def upgrade() -> None:
    op.add_column(
        "alpha_widget",
        sa.Column("note", sa.String(length=200), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("alpha_widget", "note")
