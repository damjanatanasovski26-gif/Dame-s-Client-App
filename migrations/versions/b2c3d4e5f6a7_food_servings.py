"""food servings: foods can be described per serving, diary entries can be in servings

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-12-23 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "b2c3d4e5f6a7"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade():
    # Additive only: new columns default to today's behaviour (per 100 g, logged in grams).
    with op.batch_alter_table("food_item", schema=None) as batch_op:
        # "100g": the *_per_100g columns are per 100 g (every existing food).
        # "serving": they are per one serving (e.g. one sarma), as the client entered them.
        batch_op.add_column(sa.Column("nutrition_basis", sa.String(length=10), nullable=False, server_default="100g"))
        # Weight of one serving, when known. serving_label (existing) is its name.
        batch_op.add_column(sa.Column("serving_grams", sa.Float(), nullable=True))
    with op.batch_alter_table("food_log_entry", schema=None) as batch_op:
        # What the client entered: 2 (amount) x "sarma" (unit). NULL unit = grams, as before.
        batch_op.add_column(sa.Column("amount", sa.Float(), nullable=True))
        batch_op.add_column(sa.Column("unit", sa.String(length=80), nullable=True))
        # A serving with no known weight has no grams.
        batch_op.alter_column("quantity_grams", existing_type=sa.Float(), nullable=True)


def downgrade():
    op.execute("UPDATE food_log_entry SET quantity_grams = 0 WHERE quantity_grams IS NULL")
    with op.batch_alter_table("food_log_entry", schema=None) as batch_op:
        batch_op.alter_column("quantity_grams", existing_type=sa.Float(), nullable=False)
        batch_op.drop_column("unit")
        batch_op.drop_column("amount")
    with op.batch_alter_table("food_item", schema=None) as batch_op:
        batch_op.drop_column("serving_grams")
        batch_op.drop_column("nutrition_basis")
