"""Browser sign-in: API key exchange, bearer tokens, expiry, sign-out and roles."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, update
from sqlalchemy.orm import Session

from qazaqshield.db.models import ApiKey, AuditEvent, User, WebLogin
from qazaqshield.services.ratelimit import MemoryRateLimiter
from test_api import make_key

pytestmark = pytest.mark.db


@pytest.fixture
def client(db: None, stub_model) -> Iterator[TestClient]:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app

    app = create_app(model=stub_model, limiter=MemoryRateLimiter())
    with TestClient(app) as c:
        yield c


@pytest.fixture
def orm(migrated_db: str) -> Iterator[Session]:
    eng = create_engine(migrated_db)
    with Session(eng) as s:
        yield s
    eng.dispose()


def sign_in(client: TestClient, key: str) -> str:
    r = client.post("/v1/auth/sessions", json={"api_key": key})
    assert r.status_code == 201, r.text
    token: str = r.json()["token"]
    return token


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def actions(orm: Session) -> list[tuple[str, dict[str, object]]]:
    orm.expire_all()
    rows = orm.scalars(
        select(AuditEvent).where(AuditEvent.action.startswith("auth.")).order_by(AuditEvent.id)
    ).all()
    return [(a.action, a.details) for a in rows]


def test_sign_in_returns_eight_hour_token_and_stores_only_a_digest(
    client: TestClient, orm: Session
) -> None:
    key = make_key("analyst")
    before = datetime.now(UTC)
    r = client.post("/v1/auth/sessions", json={"api_key": key})
    assert r.status_code == 201
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    token = body["token"]
    assert token.startswith("qsw_")
    assert body["user"]["role"] == "analyst"
    expires = datetime.fromisoformat(body["expires_at"])
    assert timedelta(hours=7, minutes=59) < expires - before < timedelta(hours=8, minutes=1)

    login = orm.scalars(select(WebLogin)).one()
    assert login.digest != token
    assert token not in login.digest
    assert login.revoked_at is None
    assert actions(orm) == [("auth.signin", {"key_prefix": key.split("_")[1]})]

    me = client.get("/v1/auth/me", headers=bearer(token))
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "analyst@example.test"
    assert datetime.fromisoformat(me.json()["expires_at"]) == expires


def test_me_with_api_key_has_no_expiry(client: TestClient) -> None:
    key = make_key("member")
    r = client.get("/v1/auth/me", headers={"X-API-Key": key})
    assert r.status_code == 200
    assert r.json()["expires_at"] is None


def test_no_credential_is_refused(client: TestClient) -> None:
    r = client.get("/v1/auth/me")
    assert r.status_code == 401
    assert client.delete("/v1/auth/sessions/current").status_code == 401


@pytest.mark.parametrize(
    ("key", "logged_prefix"),
    [
        ("qs_0123abcd_" + "x" * 43, "0123abcd"),
        ("qs_notahex!_secret", None),
        ("not-a-key", None),
    ],
)
def test_wrong_key_is_refused_and_audited_without_the_secret(
    client: TestClient, orm: Session, key: str, logged_prefix: str | None
) -> None:
    make_key("analyst")
    r = client.post("/v1/auth/sessions", json={"api_key": key})
    assert r.status_code == 401
    assert "token" not in r.text
    assert orm.scalars(select(WebLogin)).all() == []
    assert actions(orm) == [("auth.signin_failed", {"key_prefix": logged_prefix})]
    assert "x" * 10 not in str(actions(orm))


def test_overlong_key_is_rejected_before_lookup(client: TestClient) -> None:
    r = client.post("/v1/auth/sessions", json={"api_key": "q" * 81})
    assert r.status_code == 422


def test_expired_login_is_refused(client: TestClient, orm: Session) -> None:
    token = sign_in(client, make_key("analyst"))
    orm.execute(update(WebLogin).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    orm.commit()
    r = client.get("/v1/auth/me", headers=bearer(token))
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "Bearer"


def test_sign_out_revokes_the_token(client: TestClient, orm: Session) -> None:
    token = sign_in(client, make_key("analyst"))
    r = client.delete("/v1/auth/sessions/current", headers=bearer(token))
    assert r.status_code == 204
    assert client.get("/v1/auth/me", headers=bearer(token)).status_code == 401
    assert client.delete("/v1/auth/sessions/current", headers=bearer(token)).status_code == 401
    orm.expire_all()
    assert orm.scalars(select(WebLogin)).one().revoked_at is not None
    assert [a for a, _ in actions(orm)] == ["auth.signin", "auth.signout"]


def test_sign_out_needs_a_login_token(client: TestClient) -> None:
    r = client.delete("/v1/auth/sessions/current", headers={"X-API-Key": make_key("analyst")})
    assert r.status_code == 400


def test_revoking_the_key_ends_its_logins(client: TestClient, orm: Session) -> None:
    token = sign_in(client, make_key("analyst"))
    orm.execute(update(ApiKey).values(revoked_at=datetime.now(UTC)))
    orm.commit()
    assert client.get("/v1/auth/me", headers=bearer(token)).status_code == 401


def test_deactivated_user_is_refused(client: TestClient, orm: Session) -> None:
    key = make_key("analyst")
    token = sign_in(client, key)
    orm.execute(update(User).values(is_active=False))
    orm.commit()
    assert client.get("/v1/auth/me", headers=bearer(token)).status_code == 401
    assert client.post("/v1/auth/sessions", json={"api_key": key}).status_code == 401


def test_unknown_or_foreign_bearer_token_is_refused(client: TestClient) -> None:
    for token in ("qsw_" + "a" * 43, "eyJhbGciOiJub25lIn0.e30.", "qsw_" + "a" * 90):
        assert client.get("/v1/auth/me", headers=bearer(token)).status_code == 401


def test_both_credentials_at_once_is_a_bad_request(client: TestClient) -> None:
    key = make_key("analyst")
    token = sign_in(client, key)
    r = client.get("/v1/auth/me", headers=bearer(token) | {"X-API-Key": key})
    assert r.status_code == 400


def test_member_login_cannot_open_analyst_routes(client: TestClient) -> None:
    token = sign_in(client, make_key("member"))
    assert client.get("/v1/admin/stats", headers=bearer(token)).status_code == 403
    r = client.post(
        "/v1/admin/threat-indicators",
        json={"kind": "domain", "value": "bad.test", "source": "manual"},
        headers=bearer(token),
    )
    assert r.status_code == 403


def test_analyst_login_opens_analyst_routes_but_not_admin_ones(client: TestClient) -> None:
    token = sign_in(client, make_key("analyst"))
    assert client.get("/v1/admin/stats", headers=bearer(token)).status_code == 200
    r = client.post(
        "/v1/admin/threat-indicators",
        json={"kind": "domain", "value": "bad.test", "source": "manual"},
        headers=bearer(token),
    )
    assert r.status_code == 403


def test_role_comes_from_the_user_on_every_request(client: TestClient, orm: Session) -> None:
    token = sign_in(client, make_key("analyst"))
    orm.execute(update(User).values(role="member"))
    orm.commit()
    assert client.get("/v1/admin/stats", headers=bearer(token)).status_code == 403


def test_last_seen_moves_on_use(client: TestClient, orm: Session) -> None:
    token = sign_in(client, make_key("analyst"))
    old = datetime.now(UTC) - timedelta(hours=1)
    orm.execute(update(WebLogin).values(last_seen_at=old))
    orm.commit()
    client.get("/v1/auth/me", headers=bearer(token))
    orm.expire_all()
    seen = orm.scalars(select(WebLogin.last_seen_at)).one()
    assert seen is not None
    assert seen > old


def test_sign_in_is_rate_limited_per_address(db: None, stub_model) -> None:  # type: ignore[no-untyped-def]
    import qazaqshield.api.auth as auth_api
    from qazaqshield.api.app import create_app
    from qazaqshield.config import get_settings

    s = get_settings().model_copy(update={"rate_limit_signin_per_minute": 3})
    key = make_key("analyst")
    orig = auth_api.get_settings
    auth_api.get_settings = lambda: s  # type: ignore[assignment]
    try:
        with TestClient(create_app(s, model=stub_model, limiter=MemoryRateLimiter())) as c:
            codes = [
                c.post("/v1/auth/sessions", json={"api_key": "qs_0123abcd_wrong"}).status_code
                for _ in range(3)
            ]
            # The right key is still refused once the address has used its attempts.
            blocked = c.post("/v1/auth/sessions", json={"api_key": key})
    finally:
        auth_api.get_settings = orig
    assert codes == [401, 401, 401]
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"]


def test_purge_deletes_expired_logins(client: TestClient, orm: Session) -> None:
    from qazaqshield.services.scans import purge_expired

    sign_in(client, make_key("analyst"))
    assert purge_expired(orm, datetime.now(UTC))["web_logins"] == 0
    assert purge_expired(orm, datetime.now(UTC) + timedelta(hours=9))["web_logins"] == 1
    orm.commit()
    assert orm.scalars(select(WebLogin)).all() == []
