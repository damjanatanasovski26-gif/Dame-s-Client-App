"""workout import: history brought in from Lyfta and Hevy exports

Workouts get where they came from and a key that stops the same export from being imported
twice. Exercise names from other apps that someone matched by hand are remembered for everyone.
An upload waits in workout_import until it is reviewed.

Revision ID: b3c4d5e6f7a8
Revises: a2b3c4d5e6f7
Create Date: 2026-12-30
"""
from alembic import op
import sqlalchemy as sa


revision = "b3c4d5e6f7a8"
down_revision = "a2b3c4d5e6f7"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("workout") as batch:
        batch.add_column(sa.Column("source", sa.String(length=10), nullable=True))
        batch.add_column(sa.Column("import_key", sa.String(length=200), nullable=True))
    op.create_index("ix_workout_client_import_key", "workout", ["client_id", "import_key"])

    op.create_table(
        "exercise_alias",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("exercise_id", sa.String(length=80), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name", name="uq_exercise_alias_name"),
    )

    op.create_table(
        "workout_import",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.Column("source", sa.String(length=10), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_workout_import_client_id", "workout_import", ["client_id"])


def downgrade():
    op.drop_index("ix_workout_import_client_id", table_name="workout_import")
    op.drop_table("workout_import")
    op.drop_table("exercise_alias")
    op.drop_index("ix_workout_client_import_key", table_name="workout")
    with op.batch_alter_table("workout") as batch:
        batch.drop_column("import_key")
        batch.drop_column("source")
