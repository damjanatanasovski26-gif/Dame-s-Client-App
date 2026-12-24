"""food unit sizes: how much one tbsp/piece/slice/... of a food is, remembered per client

Revision ID: d7e8f9a0b1c2
Revises: c9f1a2b3d4e6
Create Date: 2026-12-24 21:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "d7e8f9a0b1c2"
down_revision = "c9f1a2b3d4e6"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "food_unit_size",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("food_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("unit", sa.String(length=20), nullable=False),
        sa.Column("size", sa.Float(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.ForeignKeyConstraint(["food_id"], ["food_item.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("food_id", "client_id", "unit", name="uq_food_unit_size"),
    )
    with op.batch_alter_table("food_unit_size", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_food_unit_size_food_id"), ["food_id"], unique=False)
        batch_op.create_index(batch_op.f("ix_food_unit_size_client_id"), ["client_id"], unique=False)


def downgrade():
    with op.batch_alter_table("food_unit_size", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_food_unit_size_client_id"))
        batch_op.drop_index(batch_op.f("ix_food_unit_size_food_id"))
    op.drop_table("food_unit_size")
