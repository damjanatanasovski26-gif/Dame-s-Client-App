"""supplements: a library (common ones plus clients' own) and a daily log in pills

Revision ID: e8f9a0b1c2d3
Revises: d7e8f9a0b1c2
Create Date: 2026-12-24
"""
from alembic import op
import sqlalchemy as sa


revision = "e8f9a0b1c2d3"
down_revision = "d7e8f9a0b1c2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "supplement",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=True),
        sa.Column("source_ref", sa.String(length=60), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source_ref"),
    )
    op.create_index("ix_supplement_client_id", "supplement", ["client_id"])
    op.create_table(
        "supplement_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("supplement_id", sa.Integer(), nullable=False),
        sa.Column("logged_for", sa.Date(), nullable=False),
        sa.Column("pills", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.ForeignKeyConstraint(["supplement_id"], ["supplement.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_supplement_log_client_id", "supplement_log", ["client_id"])
    op.create_index("ix_supplement_log_supplement_id", "supplement_log", ["supplement_id"])
    op.create_index("ix_supplement_log_logged_for", "supplement_log", ["logged_for"])


def downgrade():
    op.drop_index("ix_supplement_log_logged_for", table_name="supplement_log")
    op.drop_index("ix_supplement_log_supplement_id", table_name="supplement_log")
    op.drop_index("ix_supplement_log_client_id", table_name="supplement_log")
    op.drop_table("supplement_log")
    op.drop_index("ix_supplement_client_id", table_name="supplement")
    op.drop_table("supplement")
