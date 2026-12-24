"""client macro targets: daily protein, carbs and fat in grams, set by the coach

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-24 15:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "d4e5f6a7b8c9"
down_revision = "c3d4e5f6a7b8"
branch_labels = None
depends_on = None


def upgrade():
    # Additive only: NULL means "automatic" (protein from body weight, the rest from calories).
    with op.batch_alter_table("client", schema=None) as batch_op:
        batch_op.add_column(sa.Column("protein_target_g", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("carbs_target_g", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("fat_target_g", sa.Integer(), nullable=True))


def downgrade():
    with op.batch_alter_table("client", schema=None) as batch_op:
        batch_op.drop_column("fat_target_g")
        batch_op.drop_column("carbs_target_g")
        batch_op.drop_column("protein_target_g")
