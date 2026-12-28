"""Relational model.

Privacy rule: message text and full URLs submitted for scanning are NOT stored,
unless the sender ticks "Keep this message for review". A scan row keeps a keyed
fingerprint (HMAC-SHA256) of the normalized input so repeat submissions can be
counted and feedback can be linked, plus the derived assessment (category, risk,
indicator codes). Indicator evidence excerpts are not persisted because they are
fragments of user content. A kept message lives only in stored_messages, encrypted
with AES-GCM, and is deleted after its own retention period.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

JSONType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


def _uuid() -> uuid.UUID:
    return uuid.uuid4()


ROLES = ("admin", "analyst", "member")
SCAN_KINDS = ("message", "url")
RISK_LEVELS = ("low", "medium", "high", "critical")
VERDICTS = ("correct", "false_positive", "false_negative", "wrong_category")
CASE_STATUSES = ("new", "triaging", "confirmed_fraud", "false_positive", "closed")
CASE_EVENT_KINDS = (
    "created",
    "status",
    "severity",
    "assignee",
    "note",
    "scan_added",
    "message_viewed",
)
INDICATOR_KINDS = ("url", "domain", "ip")


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    role: Mapped[str] = mapped_column(Enum(*ROLES, name="user_role"), default="member")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    api_keys: Mapped[list[ApiKey]] = relationship(back_populates="user")


class ApiKey(Base):
    """API keys are 256-bit random tokens; only HMAC-SHA256(key) is stored.

    A slow password hash is unnecessary for high-entropy tokens and would make
    every request expensive; HMAC with a server secret prevents offline guessing
    if the table leaks without the secret.
    """

    __tablename__ = "api_keys"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    label: Mapped[str] = mapped_column(String(100), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The key that proved who made this one. Revoking a key revokes the keys made from it.
    parent_key_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("api_keys.id"), index=True)
    user: Mapped[User] = relationship(back_populates="api_keys")


class WebLogin(Base):
    """A browser sign-in made by exchanging an API key for a short-lived token.

    Only HMAC(token) is stored. The row points at the key that opened it, so
    revoking the key also ends every login made with it.
    """

    __tablename__ = "web_logins"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    api_key_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("api_keys.id", ondelete="CASCADE"))
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    version: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    data_kind: Mapped[str] = mapped_column(String(64))
    metrics: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (UniqueConstraint("name", "version"),)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    kind: Mapped[str] = mapped_column(Enum(*SCAN_KINDS, name="scan_kind"))
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    # Anonymous callers get a one-time receipt token; only its HMAC is kept.
    receipt_digest: Mapped[str | None] = mapped_column(String(64), unique=True)
    content_fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    language: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(32))
    risk_level: Mapped[str] = mapped_column(Enum(*RISK_LEVELS, name="risk_level"))
    risk_score: Mapped[float] = mapped_column(Float)
    model_confidence: Mapped[float | None] = mapped_column(Float)
    url_count: Mapped[int] = mapped_column(Integer, default=0)
    registrable_domains: Mapped[list[str]] = mapped_column(JSONType, default=list)
    components: Mapped[dict[str, float]] = mapped_column(JSONType, default=dict)
    model_version_id: Mapped[int | None] = mapped_column(ForeignKey("model_versions.id"))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # Rows loaded by `make demo-data`; the workspace shows a banner while any exist.
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    indicators: Mapped[list[ScanIndicator]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    __table_args__ = (
        CheckConstraint("risk_score >= 0 AND risk_score <= 1", name="ck_scans_risk_range"),
        Index("ix_scans_owner_created", "owner_id", "created_at"),
    )


class ScanIndicator(Base):
    __tablename__ = "scan_indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    code: Mapped[str] = mapped_column(String(48), index=True)
    source: Mapped[str] = mapped_column(String(24))
    severity: Mapped[str] = mapped_column(String(16))
    weight: Mapped[float] = mapped_column(Float)
    scan: Mapped[Scan] = relationship(back_populates="indicators")


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(Enum(*INDICATOR_KINDS, name="indicator_kind"))
    value: Mapped[str] = mapped_column(String(2048))
    source: Mapped[str] = mapped_column(String(64))
    threat_type: Mapped[str] = mapped_column(String(64), default="phishing")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    __table_args__ = (
        UniqueConstraint("kind", "value", "source", name="uq_threat_kind_value_source"),
        Index("ix_threat_lookup", "kind", "value", postgresql_where="active"),
    )


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    verdict: Mapped[str] = mapped_column(Enum(*VERDICTS, name="feedback_verdict"))
    suggested_category: Mapped[str | None] = mapped_column(String(32))
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (UniqueConstraint("scan_id", name="uq_feedback_one_per_scan"),)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(128))
    ip_pseudonym: Mapped[str | None] = mapped_column(String(32))
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )


class DatasetRecord(Base):
    __tablename__ = "datasets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    version: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    license: Mapped[str] = mapped_column(String(128))
    source: Mapped[str] = mapped_column(String(256))
    kind: Mapped[str] = mapped_column(String(64))
    examples: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (UniqueConstraint("name", "version"),)


class StoredMessage(Base):
    """A message its sender asked to keep for review.

    Only AES-256-GCM ciphertext is stored. The scan id is the associated data, so a
    ciphertext copied to another scan's row fails to decrypt.
    """

    __tablename__ = "stored_messages"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), unique=True
    )
    key_id: Mapped[str] = mapped_column(String(16))
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class Case(Base):
    __tablename__ = "cases"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=_uuid)
    title: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(
        Enum(*CASE_STATUSES, name="case_status"), default="new", index=True
    )
    severity: Mapped[str] = mapped_column(Enum(*RISK_LEVELS, name="risk_level", create_type=False))
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    scans: Mapped[list[CaseScan]] = relationship(cascade="all, delete-orphan")
    events: Mapped[list[CaseEvent]] = relationship(
        cascade="all, delete-orphan", order_by="CaseEvent.id"
    )


class CaseScan(Base):
    __tablename__ = "case_scans"
    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), primary_key=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class CaseEvent(Base):
    """The case timeline. Notes are the analyst's own words, never message text."""

    __tablename__ = "case_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("cases.id", ondelete="CASCADE"), index=True
    )
    actor_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(Enum(*CASE_EVENT_KINDS, name="case_event_kind"))
    body: Mapped[str | None] = mapped_column(Text)
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
