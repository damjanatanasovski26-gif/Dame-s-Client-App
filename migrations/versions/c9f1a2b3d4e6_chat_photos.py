"""chat: view-once photos (encrypted, deleted once opened); message bodies are now stored encrypted

Revision ID: c9f1a2b3d4e6
Revises: d4e5f6a7b8c9
Create Date: 2026-12-24 18:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = "c9f1a2b3d4e6"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade():
    # Additive only. Existing messages are encrypted by `flask encrypt-chat`, which runs on start.
    with op.batch_alter_table("message", schema=None) as batch_op:
        batch_op.add_column(sa.Column("photo_state", sa.String(length=10), nullable=True))
    op.create_table(
        "chat_photo",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("message_id", sa.Integer(), nullable=False),
        sa.Column("data", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["message_id"], ["message.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("chat_photo", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_chat_photo_message_id"), ["message_id"], unique=True)
        batch_op.create_index(batch_op.f("ix_chat_photo_created_at"), ["created_at"], unique=False)


def downgrade():
    with op.batch_alter_table("chat_photo", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_chat_photo_created_at"))
        batch_op.drop_index(batch_op.f("ix_chat_photo_message_id"))
    op.drop_table("chat_photo")
    with op.batch_alter_table("message", schema=None) as batch_op:
        batch_op.drop_column("photo_state")
