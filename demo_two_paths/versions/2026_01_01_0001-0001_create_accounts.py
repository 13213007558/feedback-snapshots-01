"""create accounts and ledgers

Revision ID: 0001_accounts
Revises:
Create Date: 2026-01-01 00:00:00.000000
"""

from alembic import op
import sqlalchemy as sa

revision = "0001_accounts"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "accounts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=80), nullable=False),
    )
    op.create_table(
        "ledgers",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("account_id", sa.Integer(), nullable=False),
    )
    op.create_index(
        "ix_ledgers_account_id", "ledgers", ["account_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index("ix_ledgers_account_id", table_name="ledgers")
    op.drop_table("ledgers")
    op.drop_table("accounts")
