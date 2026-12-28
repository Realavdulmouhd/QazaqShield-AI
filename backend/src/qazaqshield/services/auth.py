"""API key lookup and browser sign-in tokens."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from qazaqshield.db.models import ApiKey, User, WebLogin
from qazaqshield.services.crypto import LOGIN_PREFIX, generate_login_token, keyed_digest

LOGIN_LIFETIME = timedelta(hours=8)
_HEX = frozenset("0123456789abcdef")


def key_prefix(token: str) -> str | None:
    """Return the public prefix of a well-formed key, or None.

    Format qs_<8 hex>_<urlsafe secret>; the secret itself may contain "_".
    """
    parts = token.split("_", 2)
    if len(parts) != 3 or parts[0] != "qs" or len(parts[1]) != 8 or len(token) > 80:
        return None
    return parts[1] if set(parts[1]) <= _HEX else None


def find_key(session: Session, token: str, touch: bool = True) -> tuple[ApiKey, User] | None:
    """Return the key and its user when the key is valid, not revoked and the user active.

    With touch, the key's last use is recorded; a key only being checked is not touched."""
    if key_prefix(token) is None:
        return None
    row = session.execute(
        select(ApiKey, User).join(User).where(ApiKey.digest == keyed_digest(token, "api-key"))
    ).one_or_none()
    if row is None or row[0].revoked_at is not None or not row[1].is_active:
        return None
    key, user = row
    if touch:
        session.execute(
            update(ApiKey).where(ApiKey.id == key.id).values(last_used_at=datetime.now(UTC))
        )
    return key, user


@dataclass(frozen=True, slots=True)
class NewLogin:
    id: uuid.UUID
    token: str  # handed to the web server once, never stored
    expires_at: datetime


def open_login(session: Session, key: ApiKey, now: datetime | None = None) -> NewLogin:
    now = now or datetime.now(UTC)
    token, digest = generate_login_token()
    login = WebLogin(
        user_id=key.user_id,
        api_key_id=key.id,
        digest=digest,
        created_at=now,
        expires_at=now + LOGIN_LIFETIME,
        last_seen_at=now,
    )
    session.add(login)
    session.flush()
    return NewLogin(login.id, token, login.expires_at)


def find_login(session: Session, token: str) -> tuple[WebLogin, User] | None:
    """Return a live login and its user. A login dies when it expires, is signed out,
    its key is revoked or its user is deactivated."""
    if not token.startswith(LOGIN_PREFIX) or len(token) > 80:
        return None
    now = datetime.now(UTC)
    row = session.execute(
        select(WebLogin, User)
        .join(User, User.id == WebLogin.user_id)
        .join(ApiKey, ApiKey.id == WebLogin.api_key_id)
        .where(
            WebLogin.digest == keyed_digest(token, "web-login"),
            WebLogin.revoked_at.is_(None),
            WebLogin.expires_at > now,
            ApiKey.revoked_at.is_(None),
            User.is_active.is_(True),
        )
    ).one_or_none()
    if row is None:
        return None
    login, user = row
    session.execute(update(WebLogin).where(WebLogin.id == login.id).values(last_seen_at=now))
    return login, user


def close_login(session: Session, login_id: uuid.UUID) -> None:
    session.execute(
        update(WebLogin)
        .where(WebLogin.id == login_id, WebLogin.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
