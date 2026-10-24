"""add personal budget access and ownership

Revision ID: 7c8d9e0f1a2b
Revises: 6b7c8d9e0f1a
Create Date: 2026-10-24 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "7c8d9e0f1a2b"
down_revision = "6b7c8d9e0f1a"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "user",
        sa.Column("budget_access", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("budget_week", sa.Column("user_id", sa.Integer(), nullable=True))
    op.add_column("budget_day", sa.Column("user_id", sa.Integer(), nullable=True))

    # The previous tracker belonged solely to the admin. Preserve its history
    # under that account before making future budget records account-specific.
    bind = op.get_bind()
    admin_id = bind.execute(
        sa.text('SELECT id FROM "user" WHERE role = :role ORDER BY id LIMIT 1'),
        {"role": "admin"},
    ).scalar()
    budget_rows = bind.execute(
        sa.text("SELECT (SELECT COUNT(*) FROM budget_week) + (SELECT COUNT(*) FROM budget_day)")
    ).scalar()
    if admin_id is None and budget_rows:
        raise RuntimeError("An admin user is required to migrate existing budget data.")
    if admin_id is not None:
        bind.execute(sa.text("UPDATE budget_week SET user_id = :user_id"), {"user_id": admin_id})
        bind.execute(sa.text("UPDATE budget_day SET user_id = :user_id"), {"user_id": admin_id})

    with op.batch_alter_table("budget_week", schema=None) as batch_op:
        batch_op.drop_index("ix_budget_week_week_start")
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key("fk_budget_week_user_id_user", "user", ["user_id"], ["id"])
        batch_op.create_unique_constraint("uq_budget_week_user_week", ["user_id", "week_start"])
        batch_op.create_index("ix_budget_week_user_id", ["user_id"], unique=False)

    with op.batch_alter_table("budget_day", schema=None) as batch_op:
        batch_op.drop_index("ix_budget_day_day")
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=False)
        batch_op.create_foreign_key("fk_budget_day_user_id_user", "user", ["user_id"], ["id"])
        batch_op.create_unique_constraint("uq_budget_day_user_day", ["user_id", "day"])
        batch_op.create_index("ix_budget_day_user_id", ["user_id"], unique=False)


def downgrade():
    with op.batch_alter_table("budget_day", schema=None) as batch_op:
        batch_op.drop_index("ix_budget_day_user_id")
        batch_op.drop_constraint("uq_budget_day_user_day", type_="unique")
        batch_op.drop_constraint("fk_budget_day_user_id_user", type_="foreignkey")
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=True)
        batch_op.create_index("ix_budget_day_day", ["day"], unique=True)

    with op.batch_alter_table("budget_week", schema=None) as batch_op:
        batch_op.drop_index("ix_budget_week_user_id")
        batch_op.drop_constraint("uq_budget_week_user_week", type_="unique")
        batch_op.drop_constraint("fk_budget_week_user_id_user", type_="foreignkey")
        batch_op.alter_column("user_id", existing_type=sa.Integer(), nullable=True)
        batch_op.create_index("ix_budget_week_week_start", ["week_start"], unique=True)

    op.drop_column("budget_day", "user_id")
    op.drop_column("budget_week", "user_id")
    op.drop_column("user", "budget_access")
