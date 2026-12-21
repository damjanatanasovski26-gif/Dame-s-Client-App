"""food edits/removal and admin push subscriptions

Revision ID: a1b2c3d4e5f6
Revises: 9e0f1a2b3c4d
Create Date: 2026-12-21 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "a1b2c3d4e5f6"
down_revision = "9e0f1a2b3c4d"
branch_labels = None
depends_on = None


def upgrade():
    # Additive only: two nullable columns and one relaxed NOT NULL. No existing rows change.
    with op.batch_alter_table("food_item", schema=None) as batch_op:
        # Set when someone edits a library food, so CAPNUTRA/seed syncs stop overwriting it.
        batch_op.add_column(sa.Column("edited_at", sa.DateTime(), nullable=True))
        # Soft delete: logged diary entries keep pointing at the food, syncs don't bring it back.
        batch_op.add_column(sa.Column("deleted_at", sa.DateTime(), nullable=True))
    with op.batch_alter_table("push_subscription", schema=None) as batch_op:
        # The coach's own devices have no client.
        batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=True)


def downgrade():
    op.execute("DELETE FROM push_subscription WHERE client_id IS NULL")
    with op.batch_alter_table("push_subscription", schema=None) as batch_op:
        batch_op.alter_column("client_id", existing_type=sa.Integer(), nullable=False)
    with op.batch_alter_table("food_item", schema=None) as batch_op:
        batch_op.drop_column("deleted_at")
        batch_op.drop_column("edited_at")
