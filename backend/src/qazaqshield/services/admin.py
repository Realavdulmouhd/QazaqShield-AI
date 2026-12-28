"""Admin and self-service reads and writes: the audit log, system health, users and
roles, and a user's own API keys."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import Session

from qazaqshield.api import schemas as s
from qazaqshield.config import get_settings
from qazaqshield.db.models import (
    ApiKey,
    AuditEvent,
    Case,
    Scan,
    StoredMessage,
    ThreatIndicator,
    User,
    WebLogin,
)
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.services import content
from qazaqshield.services.crypto import generate_api_key
from qazaqshield.services.ratelimit import RateLimiter

MAX_KEYS = 10


class NotFoundError(Exception):
    pass


class InvalidError(Exception):
    pass


def audit_log(
    session: Session,
    action: str | None,
    actor: str | None,
    since: datetime | None,
    page: int,
    page_size: int,
) -> s.NumberedPage[s.AuditOut]:
    q = select(AuditEvent, User.email).outerjoin(User, User.id == AuditEvent.actor_id)
    if action:
        q = q.where(AuditEvent.action.startswith(action, autoescape=True))
    if actor:
        q = q.where(User.email == actor)
    if since:
        q = q.where(AuditEvent.created_at >= since)
    total = int(session.execute(select(func.count()).select_from(q.subquery())).scalar_one())
    rows = session.execute(
        q.order_by(AuditEvent.id.desc()).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return s.NumberedPage[s.AuditOut](
        items=[
            s.AuditOut(
                id=e.id,
                action=e.action,
                actor=email,
                target=e.target,
                details=e.details,
                created_at=e.created_at,
            )
            for e, email in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


def health(session: Session, model: LoadedModel | None, limiter: RateLimiter) -> s.HealthOut:
    settings = get_settings()
    session.execute(text("SELECT 1"))
    revision = session.execute(text("SELECT version_num FROM alembic_version")).scalar_one_or_none()
    rows = {
        name: int(session.execute(select(func.count()).select_from(table)).scalar_one())
        for name, table in (
            ("scans", Scan),
            ("stored_messages", StoredMessage),
            ("cases", Case),
            ("threat_indicators", ThreatIndicator),
            ("users", User),
            ("active_web_logins", select(WebLogin).where(WebLogin.revoked_at.is_(None)).subquery()),
        )
    }
    oldest = session.execute(select(func.min(StoredMessage.expires_at))).scalar_one_or_none()
    model_info: dict[str, Any] = (
        {"loaded": True, "version": model.version, "sha256": model.sha256}
        if model
        else {"loaded": False, "mode": "rules only"}
    )
    return s.HealthOut(
        database="ok",
        redis=limiter.health(),
        model=model_info,
        migration=revision,
        storage={
            "enabled": content.storage_enabled(),
            "next_expiry": oldest.isoformat() if oldest else None,
        },
        retention={
            "scan_days": settings.scan_retention_days,
            "content_days": settings.content_retention_days,
            "audit_days": settings.audit_retention_days,
        },
        rows=rows,
    )


def users(session: Session) -> list[s.UserOut]:
    keys = dict(
        session.execute(
            select(ApiKey.user_id, func.count())
            .where(ApiKey.revoked_at.is_(None))
            .group_by(ApiKey.user_id)
        ).all()
    )
    return [
        s.UserOut(
            id=u.id,
            email=u.email,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
            active_keys=keys.get(u.id, 0),
        )
        for u in session.execute(select(User).order_by(User.email)).scalars()
    ]


def update_user(
    session: Session, user_id: uuid.UUID, req: s.UserUpdate, actor: uuid.UUID
) -> dict[str, object]:
    user = session.get(User, user_id)
    if user is None:
        raise NotFoundError
    # An admin who demotes or disables themselves could leave nobody able to undo it.
    if user_id == actor and (req.role not in (None, "admin") or req.is_active is False):
        raise InvalidError("you cannot remove your own admin access")
    changed: dict[str, object] = {}
    if req.role and req.role != user.role:
        changed["role"] = {"before": user.role, "after": req.role}
        user.role = req.role
    if req.is_active is not None and req.is_active != user.is_active:
        changed["is_active"] = req.is_active
        user.is_active = req.is_active
        if not req.is_active:
            session.execute(
                update(WebLogin)
                .where(WebLogin.user_id == user_id, WebLogin.revoked_at.is_(None))
                .values(revoked_at=datetime.now(UTC))
            )
    return changed


def _key(k: ApiKey) -> dict[str, object]:
    return {
        "id": k.id,
        "prefix": k.prefix,
        "label": k.label,
        "created_at": k.created_at,
        "last_used_at": k.last_used_at,
        "revoked_at": k.revoked_at,
    }


def my_keys(session: Session, user_id: uuid.UUID) -> list[s.KeyOut]:
    rows = session.execute(
        select(ApiKey).where(ApiKey.user_id == user_id).order_by(ApiKey.created_at.desc())
    ).scalars()
    return [s.KeyOut.model_validate(_key(k)) for k in rows]


def create_key(
    session: Session, user_id: uuid.UUID, label: str, parent_key_id: uuid.UUID
) -> s.KeyCreated:
    live = session.execute(
        select(func.count()).where(ApiKey.user_id == user_id, ApiKey.revoked_at.is_(None))
    ).scalar_one()
    if live >= MAX_KEYS:
        raise InvalidError(f"at most {MAX_KEYS} active keys; revoke one first")
    new = generate_api_key()
    key = ApiKey(
        user_id=user_id,
        prefix=new.prefix,
        digest=new.digest,
        label=label,
        created_at=datetime.now(UTC),
        parent_key_id=parent_key_id,
    )
    session.add(key)
    session.flush()
    return s.KeyCreated.model_validate({**_key(key), "token": new.token})


def revoke_key(session: Session, user_id: uuid.UUID, key_id: uuid.UUID) -> None:
    key = session.get(ApiKey, key_id)
    # Another user's key reads as missing, so ids cannot be probed.
    if key is None or key.user_id != user_id:
        raise NotFoundError
    now = datetime.now(UTC)
    if key.revoked_at is None:
        key.revoked_at = now
    # Keys made from this one go with it, so a leaked key leaves no copies behind. The
    # walk passes through keys already revoked by hand, whose children may still be live.
    parents = [key.id]
    while parents:
        children = (
            session.execute(select(ApiKey).where(ApiKey.parent_key_id.in_(parents))).scalars().all()
        )
        for child in children:
            if child.revoked_at is None:
                child.revoked_at = now
        parents = [c.id for c in children]
