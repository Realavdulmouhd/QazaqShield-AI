"""Analyst workspace: cases with their scans and timeline, messages kept for review
(AES-GCM ciphertext only), and a demo flag on scans.

Revision ID: 9c4e2b7d1a55
Revises: 73f5f6cea3bc
Create Date: 2026-12-23
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "9c4e2b7d1a55"
down_revision: str | Sequence[str] | None = "73f5f6cea3bc"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "new", "triaging", "confirmed_fraud", "false_positive", "closed", name="case_status"
            ),
            nullable=False,
        ),
        sa.Column(
            "severity", postgresql.ENUM(name="risk_level", create_type=False), nullable=False
        ),
        sa.Column("assignee_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("is_demo", sa.Boolean(), server_default="false", nullable=False),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_cases_assignee_id"), "cases", ["assignee_id"], unique=False)
    op.create_index(op.f("ix_cases_created_at"), "cases", ["created_at"], unique=False)
    op.create_index(op.f("ix_cases_status"), "cases", ["status"], unique=False)
    op.create_table(
        "case_events",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("actor_id", sa.Uuid(), nullable=True),
        sa.Column(
            "kind",
            sa.Enum(
                "created",
                "status",
                "severity",
                "assignee",
                "note",
                "scan_added",
                "message_viewed",
                name="case_event_kind",
            ),
            nullable=False,
        ),
        sa.Column("body", sa.Text(), nullable=True),
        sa.Column(
            "details",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_case_events_case_id"), "case_events", ["case_id"], unique=False)
    op.create_table(
        "case_scans",
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column(
            "added_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
        ),
        sa.ForeignKeyConstraint(["case_id"], ["cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("case_id", "scan_id"),
    )
    op.create_index(op.f("ix_case_scans_scan_id"), "case_scans", ["scan_id"], unique=False)
    op.create_table(
        "stored_messages",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("scan_id", sa.Uuid(), nullable=False),
        sa.Column("key_id", sa.String(length=16), nullable=False),
        sa.Column("nonce", sa.LargeBinary(length=12), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id"),
    )
    op.create_index(
        op.f("ix_stored_messages_expires_at"), "stored_messages", ["expires_at"], unique=False
    )
    op.add_column(
        "scans", sa.Column("is_demo", sa.Boolean(), server_default="false", nullable=False)
    )
    op.add_column("api_keys", sa.Column("parent_key_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "api_keys_parent_key_id_fkey", "api_keys", "api_keys", ["parent_key_id"], ["id"]
    )
    op.create_index(op.f("ix_api_keys_parent_key_id"), "api_keys", ["parent_key_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_api_keys_parent_key_id"), table_name="api_keys")
    op.drop_constraint("api_keys_parent_key_id_fkey", "api_keys", type_="foreignkey")
    op.drop_column("api_keys", "parent_key_id")
    op.drop_column("scans", "is_demo")
    op.drop_index(op.f("ix_stored_messages_expires_at"), table_name="stored_messages")
    op.drop_table("stored_messages")
    op.drop_index(op.f("ix_case_scans_scan_id"), table_name="case_scans")
    op.drop_table("case_scans")
    op.drop_index(op.f("ix_case_events_case_id"), table_name="case_events")
    op.drop_table("case_events")
    op.drop_index(op.f("ix_cases_status"), table_name="cases")
    op.drop_index(op.f("ix_cases_created_at"), table_name="cases")
    op.drop_index(op.f("ix_cases_assignee_id"), table_name="cases")
    op.drop_table("cases")
    for enum in ("case_event_kind", "case_status"):
        op.execute(f"DROP TYPE IF EXISTS {enum}")
