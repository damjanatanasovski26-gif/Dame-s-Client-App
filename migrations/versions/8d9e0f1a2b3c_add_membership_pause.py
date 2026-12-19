"""add membership pause

Revision ID: 8d9e0f1a2b3c
Revises: 7c8d9e0f1a2b
Create Date: 2026-12-19 18:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "8d9e0f1a2b3c"
down_revision = "7c8d9e0f1a2b"
branch_labels = None
depends_on = None


def upgrade():
    # New table only; no existing rows are touched.
    op.create_table(
        "membership_pause",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("started_on", sa.Date(), nullable=False),
        sa.Column("ended_on", sa.Date(), nullable=True),
        sa.Column("days_added", sa.Integer(), nullable=True),
        sa.Column("note", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("membership_pause", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_membership_pause_client_id"), ["client_id"], unique=False)


def downgrade():
    with op.batch_alter_table("membership_pause", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_membership_pause_client_id"))
    op.drop_table("membership_pause")
