"""coach's own record: a client row owned by the coach for their own nutrition and progress

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-12-24 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "c3d4e5f6a7b8"
down_revision = "b2c3d4e5f6a7"
branch_labels = None
depends_on = None


def upgrade():
    # Additive only: every existing client keeps NULL (a normal client).
    with op.batch_alter_table("client", schema=None) as batch_op:
        batch_op.add_column(sa.Column("owner_user_id", sa.Integer(), nullable=True))
        batch_op.create_index(batch_op.f("ix_client_owner_user_id"), ["owner_user_id"], unique=True)


def downgrade():
    with op.batch_alter_table("client", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_client_owner_user_id"))
        batch_op.drop_column("owner_user_id")
