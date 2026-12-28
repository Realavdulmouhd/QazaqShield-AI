"""API tests against a real PostgreSQL database (migrated with Alembic)."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from qazaqshield.services.ratelimit import MemoryRateLimiter

pytestmark = pytest.mark.db
SCAM = "Уважаемый клиент! Назовите код из СМС оператору, срочно: https://halyk-secure.icu/login"


@pytest.fixture
def client(db: None, stub_model) -> Iterator[TestClient]:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app

    app = create_app(model=stub_model, limiter=MemoryRateLimiter())
    with TestClient(app) as c:
        yield c


def make_key(role: str = "member", email: str | None = None) -> str:
    import contextlib
    import io

    from qazaqshield.cli import create_user

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
        create_user(email or f"{role}@example.test", role, "test")
    return next(
        ln.split("=", 1)[1] for ln in buf.getvalue().splitlines() if ln.startswith("api_key=")
    )


def test_message_scan_and_no_content_stored(client: TestClient, migrated_db: str) -> None:
    r = client.post("/v1/scans/message", json={"text": SCAM, "locale": "ru"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["risk_level"] in ("high", "critical")
    assert body["receipt"]
    assert body["scan_id"]
    assert body["language"]["detected"] == "ru"
    # Privacy: no column in any table holds the submitted text or the URL path.
    sid = body["scan_id"]
    fb = client.post(
        f"/v1/scans/{sid}/feedback", json={"verdict": "correct", "receipt": body["receipt"]}
    )
    assert fb.status_code == 201
    eng = create_engine(migrated_db)
    with eng.connect() as c:
        tables = [
            r[0]
            for r in c.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))
        ]
        dump = " ".join(
            str(row)
            for t in tables
            for row in c.execute(text(f'SELECT * FROM "{t}"'))  # noqa: S608 - names from pg_tables
        )
    eng.dispose()
    assert {"scans", "scan_indicators", "feedback", "audit_events", "model_versions"} <= set(tables)
    for fragment in ("Назовите", "оператору", "/login", "halyk-secure.icu/login", body["receipt"]):
        assert fragment not in dump
    assert "halyk-secure.icu" in dump


def test_url_scan(client: TestClient) -> None:
    r = client.post("/v1/scans/url", json={"url": "http://kаspi.kz/login"})
    assert r.status_code == 201
    assert r.json()["risk_level"] == "critical"
    assert r.json()["urls"][0]["impersonated_brand"] == "Kaspi.kz"


def test_validation_errors_are_problem_json_without_echo(client: TestClient) -> None:
    r = client.post("/v1/scans/message", json={"text": "", "extra": "<script>"})
    assert r.status_code == 422
    assert r.headers["content-type"].startswith("application/problem+json")
    assert "<script>" not in r.text
    assert client.post("/v1/scans/url", json={"url": "a b c"}).status_code == 422
    assert client.post("/v1/scans/message", json={"text": "a\u0000b"}).status_code == 422


def test_body_size_limit(client: TestClient) -> None:
    r = client.post(
        "/v1/scans/message",
        content=b'{"text":"' + b"a" * 140_000 + b'"}',
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413


def test_text_length_limit(client: TestClient) -> None:
    r = client.post("/v1/scans/message", json={"text": "я" * 20_001})
    assert r.status_code == 422


def test_security_headers(client: TestClient) -> None:
    r = client.get("/health/live")
    h = r.headers
    assert h["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in h["content-security-policy"]
    assert h["referrer-policy"] == "no-referrer"
    assert h["x-request-id"]


def test_cors_rejects_unknown_origin(client: TestClient) -> None:
    r = client.options(
        "/v1/scans/message",
        headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"},
    )
    assert "access-control-allow-origin" not in r.headers


def test_history_requires_auth_and_is_isolated(client: TestClient) -> None:
    assert client.get("/v1/scans").status_code == 401
    a, b = make_key(email="a@example.test"), make_key(email="b@example.test")
    sid = client.post("/v1/scans/message", json={"text": SCAM}, headers={"X-API-Key": a}).json()[
        "scan_id"
    ]
    page = client.get("/v1/scans", headers={"X-API-Key": a}).json()
    assert [i["id"] for i in page["items"]] == [sid]
    assert client.get("/v1/scans", headers={"X-API-Key": b}).json()["items"] == []
    assert client.get(f"/v1/scans/{sid}", headers={"X-API-Key": b}).status_code == 404
    assert client.get(f"/v1/scans/{sid}", headers={"X-API-Key": a}).status_code == 200


def test_pagination_cursor(client: TestClient) -> None:
    k = make_key()
    for i in range(5):
        client.post("/v1/scans/message", json={"text": f"hello {i}"}, headers={"X-API-Key": k})
    p1 = client.get("/v1/scans?limit=2", headers={"X-API-Key": k}).json()
    p2 = client.get(
        f"/v1/scans?limit=2&cursor={p1['next_cursor']}", headers={"X-API-Key": k}
    ).json()
    p3 = client.get(
        f"/v1/scans?limit=2&cursor={p2['next_cursor']}", headers={"X-API-Key": k}
    ).json()
    ids = [i["id"] for p in (p1, p2, p3) for i in p["items"]]
    assert len(ids) == 5 == len(set(ids))
    assert p3["next_cursor"] is None
    assert client.get("/v1/scans?cursor=@@@", headers={"X-API-Key": k}).status_code == 400


@pytest.mark.parametrize("bad", ["nope", "qs_x_y", "qs_00000000_" + "a" * 43, "x" * 500])
def test_invalid_tokens(client: TestClient, bad: str) -> None:
    assert client.get("/v1/scans", headers={"X-API-Key": bad}).status_code == 401


def test_roles(client: TestClient) -> None:
    member, admin = make_key("member"), make_key("admin")
    assert client.get("/v1/admin/stats", headers={"X-API-Key": member}).status_code == 403
    client.post("/v1/scans/message", json={"text": SCAM})
    st = client.get("/v1/admin/stats", headers={"X-API-Key": admin}).json()
    assert st["total_scans"] == 1
    assert st["model_version"]


def test_threat_intel_flow(client: TestClient) -> None:
    admin = make_key("admin")
    r = client.post(
        "/v1/admin/threat-indicators",
        headers={"X-API-Key": admin},
        json={"kind": "domain", "value": "Totally-Normal.example", "source": "test"},
    )
    assert r.status_code == 201
    hit = client.post("/v1/scans/url", json={"url": "https://totally-normal.example/x"}).json()
    assert hit["risk_level"] == "critical"
    assert hit["urls"][0]["threat_intel_matches"][0]["source"] == "test"
    ind = r.json()["id"]
    assert (
        client.delete(
            f"/v1/admin/threat-indicators/{ind}", headers={"X-API-Key": admin}
        ).status_code
        == 204
    )
    miss = client.post("/v1/scans/url", json={"url": "https://totally-normal.example/x"}).json()
    assert miss["risk_level"] == "low"
    assert "NOT_IN_FEEDS_NOT_SAFE" in [x["code"] for x in miss["limitations"]]


def test_feedback_with_receipt(client: TestClient) -> None:
    body = client.post("/v1/scans/message", json={"text": "Your code is 1234"}).json()
    url = f"/v1/scans/{body['scan_id']}/feedback"
    assert client.post(url, json={"verdict": "false_positive"}).status_code == 404
    assert (
        client.post(url, json={"verdict": "false_positive", "receipt": "wrong"}).status_code == 404
    )
    ok = client.post(url, json={"verdict": "false_positive", "receipt": body["receipt"]})
    assert ok.status_code == 201
    again = client.post(url, json={"verdict": "correct", "receipt": body["receipt"]})
    assert again.status_code == 409


def test_rate_limit(db: None, stub_model) -> None:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app
    from qazaqshield.config import get_settings

    s = get_settings().model_copy(update={"rate_limit_anonymous_per_minute": 3})
    app = create_app(s, model=stub_model, limiter=MemoryRateLimiter())
    import qazaqshield.api.deps as deps

    orig = deps.get_settings
    deps.get_settings = lambda: s  # type: ignore[assignment]
    try:
        with TestClient(app) as c:
            codes = [c.post("/v1/scans/url", json={"url": "a.kz"}).status_code for _ in range(5)]
            last = c.post("/v1/scans/url", json={"url": "a.kz"})
    finally:
        deps.get_settings = orig
    assert codes[:3] == [201] * 3
    assert codes[3:] == [429, 429]
    assert last.headers["retry-after"]
    assert last.headers["ratelimit-remaining"] == "0"


def test_rules_only_mode_when_model_missing(db: None) -> None:
    from qazaqshield.api.app import create_app

    with TestClient(create_app(model=None, limiter=MemoryRateLimiter())) as c:
        r = c.post("/v1/scans/message", json={"text": SCAM}).json()
        assert r["model_version"] is None
        assert r["risk_level"] in ("high", "critical")
        assert c.get("/v1/model").status_code == 503
        assert "rules-only" in c.get("/health/ready").json()["model"]


def test_database_failure_returns_problem(stub_model) -> None:  # type: ignore[no-untyped-def]
    from qazaqshield.api.app import create_app
    from qazaqshield.db.session import db_session

    def broken():  # type: ignore[no-untyped-def]
        raise ConnectionError("db down")
        yield  # pragma: no cover

    app = create_app(model=stub_model, limiter=MemoryRateLimiter())
    app.dependency_overrides[db_session] = broken
    with TestClient(app, raise_server_exceptions=False) as c:
        r = c.post("/v1/scans/message", json={"text": "hello"})
    assert r.status_code == 500
    assert r.json()["title"] == "Internal Server Error"
    assert "db down" not in r.text


def test_openapi_lists_core_paths(client: TestClient) -> None:
    paths = client.get("/openapi.json").json()["paths"]
    for p in (
        "/v1/scans/message",
        "/v1/scans/url",
        "/v1/scans",
        "/v1/scans/{scan_id}/feedback",
        "/v1/admin/stats",
        "/v1/model",
    ):
        assert p in paths


def test_purge_expired(client: TestClient, migrated_db: str) -> None:
    from datetime import UTC, datetime, timedelta

    from sqlalchemy.orm import Session

    from qazaqshield.services.scans import purge_expired

    client.post("/v1/scans/message", json={"text": "hello"})
    eng = create_engine(migrated_db)
    with Session(eng) as s, s.begin():
        assert purge_expired(s, datetime.now(UTC))["scans"] == 0
        assert purge_expired(s, datetime.now(UTC) + timedelta(days=31))["scans"] == 1
    eng.dispose()


def test_api_key_secret_may_contain_underscores(client: TestClient, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import secrets

    monkeypatch.setattr(secrets, "token_urlsafe", lambda n: "a_b_c" + "x" * 38)
    k = make_key(email="u@example.test")
    assert k.count("_") >= 4
    assert client.get("/v1/scans", headers={"X-API-Key": k}).status_code == 200


def test_link_findings_follow_the_locale(client: TestClient) -> None:
    url = "https://kaspi.kz.evil.top/login"
    kk = client.post("/v1/scans/url", json={"url": url, "locale": "kk"}).json()
    ru = client.post("/v1/scans/url", json={"url": url, "locale": "ru"}).json()
    kk_text = " ".join(f["detail"] for f in kk["urls"][0]["findings"])
    ru_text = " ".join(f["detail"] for f in ru["urls"][0]["findings"])
    assert "mentions" not in kk_text
    assert "mentions" not in ru_text
    assert "атауын қамтиды" in kk_text
    assert "Упоминает" in ru_text
    msg = client.post("/v1/scans/message", json={"text": f"Кіріңіз: {url}", "locale": "kk"}).json()
    assert "атауын қамтиды" in " ".join(f["detail"] for f in msg["urls"][0]["findings"])


def test_result_carries_the_fusion_that_scored_it(client: TestClient) -> None:
    msg = client.post("/v1/scans/message", json={"text": "Tell the operator the SMS code"}).json()
    th = msg["thresholds"]
    assert 0 < th["medium"] < th["high"] < th["critical"] <= 1
    assert msg["model_weight"] is not None
    assert 0 <= msg["model_weight"] <= 1
    url = client.post("/v1/scans/url", json={"url": "https://example.kz"}).json()
    assert url["model_weight"] is None
    assert set(url["thresholds"]) == {"medium", "high", "critical"}


LONG = 20_000


@pytest.mark.parametrize("unit", ["а ", "a.", "Кoд ", "http://a.", "назовите код "])
def test_longest_message_is_scanned_in_under_two_seconds(client: TestClient, unit: str) -> None:
    import time

    text = (unit * (LONG // len(unit) + 1))[:LONG]
    start = time.perf_counter()
    r = client.post("/v1/scans/message", json={"text": text})
    assert time.perf_counter() - start < 2.0
    assert r.status_code == 201


def test_longest_kazakh_message_is_accepted_when_escaped(client: TestClient) -> None:
    import json

    # Many JSON encoders write non-ASCII as \uXXXX, six bytes per letter.
    body = json.dumps({"text": "ә" * LONG}, ensure_ascii=True)
    r = client.post("/v1/scans/message", content=body, headers={"content-type": "application/json"})
    assert r.status_code == 201


def test_oversized_text_fields_are_refused_in_under_two_seconds(client: TestClient) -> None:
    import time
    import uuid

    big = "а " * (LONG // 2)
    admin = {"X-API-Key": make_key("admin")}
    calls = [
        ("/v1/scans/message", {"text": big + "x"}, {}),
        ("/v1/scans/url", {"url": big}, {}),
        ("/v1/auth/sessions", {"api_key": big}, {}),
        (f"/v1/scans/{uuid.uuid4()}/feedback", {"verdict": "correct", "note": big}, {}),
        ("/v1/admin/threat-indicators", {"kind": "url", "value": big, "source": "t"}, admin),
    ]
    for path, body, headers in calls:
        start = time.perf_counter()
        r = client.post(path, json=body, headers=headers)
        assert time.perf_counter() - start < 2.0, path
        assert r.status_code == 422, path
