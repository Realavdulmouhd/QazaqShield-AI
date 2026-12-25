"""Messages kept for review at the sender's request.

AES-256-GCM with a random 96-bit nonce per message and the scan id as associated
data. The key comes from QS_CONTENT_KEY and never reaches the database; key_id is a
short keyed digest of the key, so a row records which key wrote it without revealing
the key.
"""

from __future__ import annotations

import base64
import os
import uuid
from datetime import UTC, datetime, timedelta

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from qazaqshield.config import get_settings
from qazaqshield.db.models import StoredMessage
from qazaqshield.services.crypto import keyed_digest


class StorageUnavailableError(Exception):
    """No content key is configured, so nothing can be kept or read."""


class UnreadableError(Exception):
    """The ciphertext does not open with the configured key."""


def _key() -> bytes:
    secret = get_settings().content_key
    if secret is None:
        raise StorageUnavailableError
    return base64.b64decode(secret.get_secret_value())


def key_id() -> str:
    return keyed_digest(base64.b64encode(_key()).decode(), "content-key")[:16]


def storage_enabled() -> bool:
    return get_settings().content_key is not None


def keep(
    session: Session,
    scan_id: uuid.UUID,
    text: str,
    scan_expires_at: datetime,
    now: datetime | None = None,
) -> None:
    now = now or datetime.now(UTC)
    # The cascade deletes the text with its scan, but only when the purge runs; capping
    # here stops it being readable in between when scan retention is the shorter one.
    expires_at = min(now + timedelta(days=get_settings().content_retention_days), scan_expires_at)
    nonce = os.urandom(12)
    sealed = AESGCM(_key()).encrypt(nonce, text.encode("utf-8"), scan_id.bytes)
    session.add(
        StoredMessage(
            scan_id=scan_id,
            key_id=key_id(),
            nonce=nonce,
            ciphertext=sealed,
            created_at=now,
            expires_at=expires_at,
        )
    )


def read(session: Session, scan_id: uuid.UUID) -> tuple[str, datetime] | None:
    """The kept text and when it will be deleted, or None when nothing was kept or it
    has passed its retention date (the purge job may not have run yet)."""
    row = session.execute(
        select(StoredMessage).where(StoredMessage.scan_id == scan_id)
    ).scalar_one_or_none()
    if row is None or row.expires_at <= datetime.now(UTC):
        return None
    try:
        text = AESGCM(_key()).decrypt(row.nonce, row.ciphertext, scan_id.bytes)
    except InvalidTag as exc:
        raise UnreadableError from exc
    return text.decode("utf-8"), row.expires_at


def purge(session: Session, now: datetime | None = None) -> int:
    res = session.execute(
        delete(StoredMessage).where(StoredMessage.expires_at <= (now or datetime.now(UTC)))
    )
    return int(getattr(res, "rowcount", 0) or 0)
