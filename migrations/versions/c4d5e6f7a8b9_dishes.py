"""dishes: saved sets of ingredients, and logged dishes in the diary

A dish is logged as one diary entry per ingredient; the entries share dish_group and carry
the dish's name, so the diary can show them as one row.

Revision ID: c4d5e6f7a8b9
Revises: b3c4d5e6f7a8
Create Date: 2026-12-30
"""
from alembic import op
import sqlalchemy as sa


revision = "c4d5e6f7a8b9"
down_revision = "b3c4d5e6f7a8"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "dish",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("items", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("deleted_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_dish_client_id", "dish", ["client_id"])
    with op.batch_alter_table("food_log_entry") as batch:
        batch.add_column(sa.Column("dish_group", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("dish_name", sa.String(length=120), nullable=True))
        batch.add_column(sa.Column("dish_id", sa.Integer(), nullable=True))
    op.create_index("ix_food_log_entry_dish_group", "food_log_entry", ["dish_group"])


def downgrade():
    op.drop_index("ix_food_log_entry_dish_group", table_name="food_log_entry")
    with op.batch_alter_table("food_log_entry") as batch:
        batch.drop_column("dish_id")
        batch.drop_column("dish_name")
        batch.drop_column("dish_group")
    op.drop_index("ix_dish_client_id", table_name="dish")
    op.drop_table("dish")
