"""add account status column

Revision ID: 0002_status
Revises: 0001_accounts
Create Date: 2026-01-02 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_status"
down_revision = "0001_accounts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "accounts",
        sa.Column("status", sa.String(length=20), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("accounts", "status")
