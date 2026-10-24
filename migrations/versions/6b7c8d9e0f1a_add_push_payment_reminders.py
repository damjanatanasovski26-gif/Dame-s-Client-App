"""add push payment reminders

Revision ID: 6b7c8d9e0f1a
Revises: 4e5c2a6adaee
Create Date: 2026-10-04 12:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "6b7c8d9e0f1a"
down_revision = "4e5c2a6adaee"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "push_subscription",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("endpoint", sa.Text(), nullable=False),
        sa.Column("p256dh", sa.Text(), nullable=False),
        sa.Column("auth", sa.Text(), nullable=False),
        sa.Column("user_agent", sa.String(length=300), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("endpoint"),
    )
    op.create_index(op.f("ix_push_subscription_client_id"), "push_subscription", ["client_id"], unique=False)
    op.create_index(op.f("ix_push_subscription_user_id"), "push_subscription", ["user_id"], unique=False)

    op.create_table(
        "payment_reminder_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("payment_id", sa.Integer(), nullable=False),
        sa.Column("reminder_key", sa.String(length=20), nullable=False),
        sa.Column("sent_on", sa.Date(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.ForeignKeyConstraint(["payment_id"], ["payment.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "payment_id", "reminder_key", name="uq_payment_reminder_once"),
    )
    op.create_index(op.f("ix_payment_reminder_log_client_id"), "payment_reminder_log", ["client_id"], unique=False)
    op.create_index(op.f("ix_payment_reminder_log_payment_id"), "payment_reminder_log", ["payment_id"], unique=False)
    op.create_index(op.f("ix_payment_reminder_log_sent_on"), "payment_reminder_log", ["sent_on"], unique=False)

    op.create_table(
        "weight_reminder_log",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("reminder_key", sa.String(length=20), nullable=False),
        sa.Column("sent_on", sa.Date(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("client_id", "reminder_key", "sent_on", name="uq_weight_reminder_once_per_day"),
    )
    op.create_index(op.f("ix_weight_reminder_log_client_id"), "weight_reminder_log", ["client_id"], unique=False)
    op.create_index(op.f("ix_weight_reminder_log_sent_on"), "weight_reminder_log", ["sent_on"], unique=False)


def downgrade():
    op.drop_index(op.f("ix_weight_reminder_log_sent_on"), table_name="weight_reminder_log")
    op.drop_index(op.f("ix_weight_reminder_log_client_id"), table_name="weight_reminder_log")
    op.drop_table("weight_reminder_log")

    op.drop_index(op.f("ix_payment_reminder_log_sent_on"), table_name="payment_reminder_log")
    op.drop_index(op.f("ix_payment_reminder_log_payment_id"), table_name="payment_reminder_log")
    op.drop_index(op.f("ix_payment_reminder_log_client_id"), table_name="payment_reminder_log")
    op.drop_table("payment_reminder_log")

    op.drop_index(op.f("ix_push_subscription_user_id"), table_name="push_subscription")
    op.drop_index(op.f("ix_push_subscription_client_id"), table_name="push_subscription")
    op.drop_table("push_subscription")
