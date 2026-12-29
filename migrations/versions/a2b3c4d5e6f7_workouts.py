"""workouts: logged sessions and their sets (history, previous values, records)

Revision ID: a2b3c4d5e6f7
Revises: f1a2b3c4d5e6
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa


revision = "a2b3c4d5e6f7"
down_revision = "f1a2b3c4d5e6"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "workout",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("routine_id", sa.Integer(), nullable=True),
        sa.Column("started_by_user_id", sa.Integer(), nullable=True),
        sa.Column("logged_by", sa.String(length=10), nullable=False),
        sa.Column("name", sa.String(length=80), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
        sa.Column("seconds", sa.Integer(), nullable=False),
        sa.Column("volume", sa.Float(), nullable=False),
        sa.Column("set_count", sa.Integer(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("exercises", sa.JSON(), nullable=False),
        sa.Column("draft", sa.JSON(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_workout_client_id", "workout", ["client_id"])
    op.create_index("ix_workout_routine_id", "workout", ["routine_id"])
    op.create_index("ix_workout_started_by_user_id", "workout", ["started_by_user_id"])
    op.create_index("ix_workout_finished_at", "workout", ["finished_at"])
    op.create_table(
        "workout_set",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("workout_id", sa.Integer(), nullable=False),
        sa.Column("client_id", sa.Integer(), nullable=False),
        sa.Column("exercise_id", sa.String(length=80), nullable=False),
        sa.Column("exercise_index", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("set_type", sa.String(length=10), nullable=False),
        sa.Column("kg", sa.Float(), nullable=True),
        sa.Column("reps", sa.Integer(), nullable=False),
        sa.Column("records", sa.String(length=40), nullable=False),
        sa.Column("finished_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["client_id"], ["client.id"]),
        sa.ForeignKeyConstraint(["workout_id"], ["workout.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_workout_set_workout_id", "workout_set", ["workout_id"])
    op.create_index("ix_workout_set_client_exercise", "workout_set", ["client_id", "exercise_id", "workout_id"])


def downgrade():
    op.drop_index("ix_workout_set_client_exercise", table_name="workout_set")
    op.drop_index("ix_workout_set_workout_id", table_name="workout_set")
    op.drop_table("workout_set")
    op.drop_index("ix_workout_finished_at", table_name="workout")
    op.drop_index("ix_workout_started_by_user_id", table_name="workout")
    op.drop_index("ix_workout_routine_id", table_name="workout")
    op.drop_index("ix_workout_client_id", table_name="workout")
    op.drop_table("workout")
