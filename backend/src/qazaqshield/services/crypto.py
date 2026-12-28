"""Keyed hashing and token generation."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from qazaqshield.config import get_settings

API_KEY_PREFIX = "qs"
LOGIN_PREFIX = "qsw_"


def keyed_digest(value: str, purpose: str) -> str:
    """HMAC-SHA256 with domain separation, so a digest made for one purpose
    (e.g. content fingerprint) cannot be matched against another (API keys)."""
    key = get_settings().hash_key.get_secret_value().encode()
    return hmac.new(key, f"{purpose}\x00{value}".encode(), hashlib.sha256).hexdigest()


def ip_pseudonym(ip: str | None) -> str | None:
    return keyed_digest(ip, "ip")[:32] if ip else None


@dataclass(frozen=True, slots=True)
class NewApiKey:
    token: str  # shown to the user once, never stored
    prefix: str
    digest: str


def generate_api_key() -> NewApiKey:
    prefix = secrets.token_hex(4)
    token = f"{API_KEY_PREFIX}_{prefix}_{secrets.token_urlsafe(32)}"
    return NewApiKey(token, prefix, keyed_digest(token, "api-key"))


def generate_login_token() -> tuple[str, str]:
    token = LOGIN_PREFIX + secrets.token_urlsafe(32)
    return token, keyed_digest(token, "web-login")


def generate_receipt() -> tuple[str, str]:
    token = secrets.token_urlsafe(24)
    return token, keyed_digest(token, "receipt")


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
