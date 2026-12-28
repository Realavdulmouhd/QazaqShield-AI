"""Analyst workspace: cases, kept messages, indicators, STIX, campaigns, admin."""

from __future__ import annotations

import base64
import json
import os
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from sqlalchemy import create_engine, func, select, text, update
from sqlalchemy.orm import Session

from qazaqshield.config import get_settings
from qazaqshield.db.models import ApiKey, AuditEvent, Scan, StoredMessage, User, WebLogin
from qazaqshield.engine.i18n import FINDINGS, INDICATORS, t
from qazaqshield.services import content, demo, ratelimit
from qazaqshield.services.ratelimit import MemoryRateLimiter
from test_api import make_key
from test_auth import bearer, sign_in

KEY = base64.b64encode(bytes(range(32))).decode()
SCAM = (
    "Здравствуйте, это служба безопасности Kaspi. На вас оформляют кредит. "
    "Назовите код из SMS, чтобы отменить заявку, и никому не говорите. https://kaspi-secure.top/login"
)
BENIGN = "Встречаемся завтра в 10:00 у входа в библиотеку, возьми ноутбук."


@pytest.fixture
def keyed() -> Iterator[None]:
    os.environ["QS_CONTENT_KEY"] = KEY
    get_settings.cache_clear()
    yield
    del os.environ["QS_CONTENT_KEY"]
    get_settings.cache_clear()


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


def analyst(client: TestClient, email: str = "analyst@qazaqshield.test") -> dict[str, str]:
    return bearer(sign_in(client, make_key("analyst", email)))


def scan(client: TestClient, body: str = SCAM, keep: bool = False) -> str:
    r = client.post(
        "/v1/scans/message", json={"text": body, "locale": "ru", "keep_for_review": keep}
    )
    assert r.status_code == 201, r.text
    scan_id: str = r.json()["scan_id"]
    return scan_id


def open_case(client: TestClient, h: dict[str, str], *ids: str) -> dict[str, object]:
    r = client.post("/v1/cases", json={"title": "Kaspi calls", "scan_ids": list(ids)}, headers=h)
    assert r.status_code == 201, r.text
    out: dict[str, object] = r.json()
    return out


# Consent and storage


def test_text_is_not_stored_in_any_table_without_consent(
    client: TestClient, orm: Session, keyed: None
) -> None:
    marker = "Uniq7Marker-Ж " + SCAM
    h = analyst(client)
    scan_id = scan(client, marker)
    open_case(client, h, scan_id)
    tables = orm.execute(
        text(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name <> 'alembic_version'"
        )
    ).all()
    assert {t for t, _ in tables} >= {"scans", "cases", "case_events", "stored_messages"}
    for table, column in tables:
        hit = orm.execute(
            # Names come from information_schema, not from input.
            text(f'SELECT count(*) FROM "{table}" WHERE "{column}"::text LIKE :m'),  # noqa: S608
            {"m": "%Uniq7Marker%"},
        ).scalar_one()
        assert hit == 0, f"{table}.{column} holds message text"
    assert orm.execute(select(StoredMessage)).first() is None


def test_kept_text_is_ciphertext_and_needs_the_key(
    client: TestClient, orm: Session, keyed: None
) -> None:
    scan_id = uuid.UUID(scan(client, keep=True))
    row = orm.execute(select(StoredMessage)).scalar_one()
    assert row.scan_id == scan_id
    assert b"Kaspi" not in row.ciphertext
    assert len(row.nonce) == 12
    assert timedelta(days=30) - (row.expires_at - row.created_at) < timedelta(seconds=1)
    assert content.read(orm, scan_id) == (SCAM, row.expires_at)

    os.environ["QS_CONTENT_KEY"] = base64.b64encode(b"\x01" * 32).decode()
    get_settings.cache_clear()
    with pytest.raises(content.UnreadableError):
        content.read(orm, scan_id)


def test_ciphertext_is_bound_to_its_scan(client: TestClient, orm: Session, keyed: None) -> None:
    first = uuid.UUID(scan(client, keep=True))
    other = uuid.UUID(scan(client, BENIGN))
    orm.execute(update(StoredMessage).values(scan_id=other))
    orm.commit()
    with pytest.raises(content.UnreadableError):
        content.read(orm, other)
    assert content.read(orm, first) is None


def test_keep_without_a_key_is_refused_and_stores_nothing(client: TestClient, orm: Session) -> None:
    r = client.post("/v1/scans/message", json={"text": SCAM, "keep_for_review": True})
    assert r.status_code == 503
    assert orm.execute(select(Scan)).first() is None
    assert orm.execute(select(StoredMessage)).first() is None


def test_bad_content_key_is_rejected_at_startup() -> None:
    from pydantic import ValidationError

    from qazaqshield.config import Settings

    with pytest.raises(ValidationError):
        Settings(content_key="c2hvcnQ=")
    assert Settings(content_key="").content_key is None


def test_retention_job_deletes_kept_text(client: TestClient, orm: Session, keyed: None) -> None:
    from qazaqshield.services.scans import purge_expired

    scan_id = uuid.UUID(scan(client, keep=True))
    assert purge_expired(orm)["stored_messages"] == 0
    orm.execute(update(StoredMessage).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
    assert content.read(orm, scan_id) is None
    assert purge_expired(orm)["stored_messages"] == 1
    orm.commit()
    assert orm.execute(select(StoredMessage)).first() is None
    assert orm.get(Scan, scan_id) is not None


def test_deleting_a_scan_deletes_its_kept_text(
    client: TestClient, orm: Session, keyed: None
) -> None:
    scan_id = uuid.UUID(scan(client, keep=True))
    orm.execute(text("DELETE FROM scans WHERE id = :i"), {"i": scan_id})
    orm.commit()
    assert orm.execute(select(StoredMessage)).first() is None


def test_kept_text_never_outlives_its_scan(
    client: TestClient, orm: Session, keyed: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("QS_SCAN_RETENTION_DAYS", "7")
    get_settings.cache_clear()
    scan_id = uuid.UUID(scan(client, keep=True))
    kept = orm.execute(select(StoredMessage)).scalar_one()
    row = orm.get(Scan, scan_id)
    assert row is not None
    assert kept.expires_at == row.expires_at
    assert kept.expires_at < datetime.now(UTC) + timedelta(days=8)


# Reading a kept message


def test_kept_message_is_read_only_through_a_linked_case_and_audited(
    client: TestClient, orm: Session, keyed: None
) -> None:
    h = analyst(client)
    kept = scan(client, keep=True)
    unlinked = scan(client, keep=True)
    case = open_case(client, h, kept)
    url = f"/v1/cases/{case['id']}/scans/{kept}/message"

    r = client.get(url, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["text"] == SCAM
    assert r.headers["cache-control"] == "no-store"
    assert any(i["code"] == "ASK_OTP_CODE" and i["evidence"] for i in r.json()["indicators"])

    assert (
        client.get(f"/v1/cases/{case['id']}/scans/{unlinked}/message", headers=h).status_code == 404
    )
    member = bearer(sign_in(client, make_key("member", "m@qazaqshield.test")))
    assert client.get(url, headers=member).status_code == 403
    assert client.get(url).status_code == 401

    views = (
        orm.execute(select(AuditEvent).where(AuditEvent.action == "stored_message.view"))
        .scalars()
        .all()
    )
    assert [(v.target, v.details["case_id"]) for v in views] == [(kept, case["id"])]
    events = client.get(f"/v1/cases/{case['id']}", headers=h).json()["events"]
    assert [e["kind"] for e in events][-1] == "message_viewed"


def test_reading_kept_messages_is_rate_limited(
    client: TestClient, keyed: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = analyst(client)
    kept = scan(client, keep=True)
    case = open_case(client, h, kept)
    url = f"/v1/cases/{case['id']}/scans/{kept}/message"
    limit = get_settings().rate_limit_key_per_minute
    client.app.state.limiter = MemoryRateLimiter()  # type: ignore[attr-defined]
    # The limiter counts per clock minute; a minute ending mid-loop would reset it.
    frozen = time.time()
    monkeypatch.setattr(ratelimit, "time", SimpleNamespace(time=lambda: frozen))
    codes = [client.get(url, headers=h).status_code for _ in range(limit + 1)]
    assert codes[:limit] == [200] * limit
    assert codes[-1] == 429


def test_case_links_notes_and_layer_exports_are_audited(client: TestClient, orm: Session) -> None:
    h = analyst(client)
    first, second = scan(client), scan(client)
    case = open_case(client, h, first)
    note = client.post(f"/v1/cases/{case['id']}/notes", json={"body": "called the bank"}, headers=h)
    assert note.status_code == 201
    link = client.post(f"/v1/cases/{case['id']}/scans", json={"scan_ids": [second]}, headers=h)
    assert link.status_code == 200
    assert client.get("/v1/workspace/attack-layer", headers=h).status_code == 200
    rows = {
        e.action: e
        for e in orm.execute(select(AuditEvent).where(AuditEvent.action.like("case.%")))
        .scalars()
        .all()
    }
    assert rows["case.create"].details["scan_ids"] == [first]
    assert rows["case.scans_add"].details["scan_ids"] == [second]
    assert rows["case.note"].target == case["id"]
    assert "called the bank" not in str(rows["case.note"].details)
    exports = select(AuditEvent).where(AuditEvent.action == "attack_layer.export")
    assert orm.execute(exports).first()


@pytest.mark.parametrize("state", ["expired", "revoked"])
def test_ended_sign_in_cannot_read_cases(
    client: TestClient, orm: Session, keyed: None, state: str
) -> None:
    h = analyst(client)
    case = open_case(client, h, scan(client, keep=True))
    col = WebLogin.expires_at if state == "expired" else WebLogin.revoked_at
    orm.execute(update(WebLogin).values({col: datetime.now(UTC) - timedelta(seconds=1)}))
    orm.commit()
    assert client.get(f"/v1/cases/{case['id']}", headers=h).status_code == 401


# Cases


def test_case_lifecycle_records_every_change(client: TestClient, orm: Session) -> None:
    h = analyst(client)
    a, b = scan(client), scan(client, BENIGN)
    case = open_case(client, h, a)
    assert case["status"] == "new"
    assert case["severity"] in ("high", "critical")
    me = orm.execute(select(User.id).where(User.email == "analyst@qazaqshield.test")).scalar_one()

    cid = case["id"]
    assert (
        client.patch(f"/v1/cases/{cid}", json={"status": "triaging"}, headers=h).status_code == 200
    )
    assert (
        client.patch(f"/v1/cases/{cid}", json={"severity": "medium"}, headers=h).status_code == 200
    )
    r = client.patch(f"/v1/cases/{cid}", json={"assignee_id": str(me)}, headers=h)
    assert r.json()["assignee"] == "analyst@qazaqshield.test"
    assert (
        client.post(
            f"/v1/cases/{cid}/notes", json={"body": "Same caller script"}, headers=h
        ).status_code
        == 201
    )
    assert (
        client.post(f"/v1/cases/{cid}/scans", json={"scan_ids": [b, b]}, headers=h).status_code
        == 200
    )
    out = client.patch(f"/v1/cases/{cid}", json={"status": "confirmed_fraud"}, headers=h).json()

    kinds = [e["kind"] for e in out["events"]]
    assert kinds == [
        "created",
        "scan_added",
        "status",
        "severity",
        "assignee",
        "note",
        "scan_added",
        "status",
    ]
    assert out["scan_count"] == 2
    assert out["events"][2]["details"] == {"before": "new", "after": "triaging"}
    assert all(e["actor"] == "analyst@qazaqshield.test" for e in out["events"])

    listed = client.get("/v1/cases", params={"status": "confirmed_fraud"}, headers=h).json()
    assert listed["total"] == 1
    assert listed["items"][0]["scan_count"] == 2
    assert client.get("/v1/cases", params={"status": "new"}, headers=h).json()["total"] == 0


def test_case_rejects_unknown_scans_bad_assignees_and_wrong_roles(
    client: TestClient, orm: Session
) -> None:
    h = analyst(client)
    r = client.post("/v1/cases", json={"title": "x", "scan_ids": [str(uuid.uuid4())]}, headers=h)
    assert r.status_code == 422
    case = open_case(client, h, scan(client))
    make_key("member", "plain@qazaqshield.test")
    member_id = orm.execute(
        select(User.id).where(User.email == "plain@qazaqshield.test")
    ).scalar_one()
    r = client.patch(f"/v1/cases/{case['id']}", json={"assignee_id": str(member_id)}, headers=h)
    assert r.status_code == 422
    people = client.get("/v1/workspace/assignees", headers=h).json()
    assert [p["label"] for p in people] == ["analyst@qazaqshield.test"]
    assert (
        client.patch(f"/v1/cases/{uuid.uuid4()}", json={"status": "closed"}, headers=h).status_code
        == 404
    )
    r = client.patch(f"/v1/cases/{case['id']}", json={"status": "archived"}, headers=h)
    assert r.status_code == 422
    member = bearer(sign_in(client, make_key("member", "m2@qazaqshield.test")))
    assert client.get("/v1/cases", headers=member).status_code == 403
    assert (
        client.post("/v1/cases", json={"title": "x", "scan_ids": [str(uuid.uuid4())]}).status_code
        == 401
    )


# Workspace reads


def test_scan_table_paginates_filters_and_sorts(client: TestClient) -> None:
    h = analyst(client)
    for _ in range(3):
        scan(client)
    for _ in range(2):
        scan(client, BENIGN)
    page = client.get("/v1/workspace/scans", params={"page_size": 2}, headers=h).json()
    assert page["total"] == 5
    assert len(page["items"]) == 2
    second = client.get("/v1/workspace/scans", params={"page_size": 2, "page": 2}, headers=h).json()
    assert {x["id"] for x in page["items"]}.isdisjoint({x["id"] for x in second["items"]})
    low = client.get("/v1/workspace/scans", params={"risk": "low"}, headers=h).json()
    assert low["total"] == 2
    by_score = client.get(
        "/v1/workspace/scans", params={"sort": "risk_score", "order": "asc"}, headers=h
    ).json()["items"]
    assert [x["risk_score"] for x in by_score] == sorted(x["risk_score"] for x in by_score)
    dom = client.get("/v1/workspace/scans", params={"domain": "kaspi-secure.top"}, headers=h).json()
    assert dom["total"] == 3
    code = client.get("/v1/workspace/scans", params={"code": "ASK_OTP_CODE"}, headers=h).json()
    assert code["total"] == 3
    assert client.get("/v1/workspace/scans", params={"sort": "email"}, headers=h).status_code == 422


def test_scan_detail_shows_formula_evidence_and_attack(client: TestClient) -> None:
    from qazaqshield.engine.pipeline import DEFAULT_FUSION

    h = analyst(client)
    d = client.get(f"/v1/workspace/scans/{scan(client)}", headers=h).json()
    assert d["model_weight"] == pytest.approx(DEFAULT_FUSION.model_weight)
    comp = d["components"]
    expected_text = (
        d["model_weight"] * comp["model_p_non_benign"]
        + (1 - d["model_weight"]) * comp["tactic_rules"]
    )
    assert comp["text"] == pytest.approx(expected_text, abs=1e-3)
    assert {r["code"] for r in d["rules"]} >= {"ASK_OTP_CODE", "SECRECY_REQUEST"}
    assert all(r["title"] and r["techniques"] for r in d["rules"] if r["weight"] > 0)
    assert any(f["code"] == "BRAND_IN_HOST" for f in d["link_findings"])
    assert {"T1598", "T1583.001"} <= {t["id"] for t in d["techniques"]}
    # The classifier's signal is a prediction and is never listed as observed evidence.
    assert [m["code"] for m in d["model_signals"]] == ["MODEL_SIGNAL"]
    assert "MODEL_SIGNAL" not in {e["code"] for e in d["rules"] + d["link_findings"] + d["other"]}
    assert d["timeline"][0]["kind"] == "scanned"
    assert client.get(f"/v1/workspace/scans/{uuid.uuid4()}", headers=h).status_code == 404


def test_overview_counts_real_rows(client: TestClient) -> None:
    h = analyst(client)
    empty = client.get("/v1/workspace/overview", headers=h).json()
    assert empty["total_scans"] == 0
    assert len(empty["scans_per_day"]) == 30
    open_case(client, h, scan(client))
    scan(client, BENIGN)
    o = client.get("/v1/workspace/overview", headers=h).json()
    assert o["total_scans"] == 2
    assert sum(sum(v for k, v in d.items() if k != "date") for d in o["scans_per_day"]) == 2
    assert {c["key"] for c in o["languages"]} == {"ru"}
    assert any(c["key"] == "ASK_OTP_CODE" for c in o["top_rules"])
    assert o["open_cases"] == [{"key": "new", "count": 1, "label": None}]
    assert o["model_version"]


def test_overview_names_rules_and_findings_in_each_locale(client: TestClient) -> None:
    h = analyst(client)
    scan(client)
    names = {
        loc: client.get("/v1/workspace/overview", params={"locale": loc}, headers=h).json()
        for loc in ("kk", "ru", "en")
    }
    for loc, o in names.items():
        rule = next(c for c in o["top_rules"] if c["key"] == "ASK_OTP_CODE")
        assert rule["label"] == t(INDICATORS, "ASK_OTP_CODE", loc)
        link = next(c for c in o["top_link_findings"] if c["key"] == "BRAND_IN_HOST")
        # One count covers every brand, so no single brand goes in its name.
        assert link["label"] == t(FINDINGS, "BRAND_IN_HOST", loc).replace("{brand}", "…")
        score = next(c for c in o["top_link_findings"] if c["key"] == "URL_RISK")
        assert score["label"] == t(INDICATORS, "URL_RISK", loc)
        assert all(c["label"] != c["key"] for c in o["top_rules"] + o["top_link_findings"])
    assert len({o["top_rules"][0]["label"] for o in names.values()}) == 3
    default = client.get("/v1/workspace/overview", headers=h).json()
    assert default["top_rules"] == names["en"]["top_rules"]
    bad = client.get("/v1/workspace/overview", params={"locale": "de"}, headers=h)
    assert bad.status_code == 422


def test_indicators_and_search(client: TestClient) -> None:
    h = analyst(client)
    scan_id = scan(client)
    scan(client)
    rows = client.get("/v1/workspace/indicators", headers=h).json()
    row = next(r for r in rows if r["value"] == "kaspi-secure.top")
    assert row["count"] == 2
    assert row["origin"] == "scans"
    assert "BRAND_IN_HOST" in row["findings"]
    assert (
        client.get(
            "/v1/workspace/indicators",
            params={"min_risk": "critical", "domain": "nope.kz"},
            headers=h,
        ).json()
        == []
    )

    hits = client.get("/v1/workspace/search", params={"q": "kaspi-sec"}, headers=h).json()
    assert hits == [{"kind": "domain", "id": "kaspi-secure.top", "label": "kaspi-secure.top"}]
    assert (
        client.get("/v1/workspace/search", params={"q": scan_id}, headers=h).json()[0]["kind"]
        == "scan"
    )
    assert client.get("/v1/workspace/search", params={"q": "k%"}, headers=h).json() == []


def _stix_validator() -> Draft202012Validator:
    root = Path(__file__).parent / "stix21" / "schemas"
    resources = []
    for path in root.rglob("*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc)))
    registry = Registry().with_resources(resources)
    bundle = json.loads((root / "common" / "bundle.json").read_text(encoding="utf-8"))
    return Draft202012Validator(bundle, registry=registry)


def _object_validator(kind: str) -> Draft202012Validator:
    root = Path(__file__).parent / "stix21" / "schemas"
    resources = []
    for path in root.rglob("*.json"):
        doc = json.loads(path.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc)))
    registry = Registry().with_resources(resources)
    sub = {"identity": "sdos/identity.json", "indicator": "sdos/indicator.json"}[kind]
    schema = json.loads((root / sub).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, registry=registry)


def test_stix_bundle_validates_against_the_stix_21_schemas(
    client: TestClient, orm: Session
) -> None:
    h = analyst(client)
    scan(client)
    admin = bearer(sign_in(client, make_key("admin", "admin@qazaqshield.test")))
    client.post(
        "/v1/admin/threat-indicators",
        json={
            "kind": "url",
            "value": "http://kaspi-bonus.test/it's",
            "threat_type": "phishing",
            "source": "test",
        },
        headers=admin,
    )
    r = client.get("/v1/workspace/indicators/stix", headers=h)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/stix+json")
    bundle = r.json()
    errors = list(_stix_validator().iter_errors(bundle))
    assert errors == []
    for obj in bundle["objects"]:
        assert list(_object_validator(obj["type"]).iter_errors(obj)) == []
    patterns = [o["pattern"] for o in bundle["objects"] if o["type"] == "indicator"]
    assert "[domain-name:value = 'kaspi-secure.top']" in patterns
    assert any("\\'" in p for p in patterns)

    one = client.get(
        "/v1/workspace/indicators/stix",
        params={"domain": "kaspi-secure.top", "feeds": False},
        headers=h,
    ).json()
    assert [o["type"] for o in one["objects"]] == ["identity", "indicator"]
    again = client.get(
        "/v1/workspace/indicators/stix",
        params={"domain": "kaspi-secure.top", "feeds": False},
        headers=h,
    ).json()
    assert one["objects"][1]["id"] == again["objects"][1]["id"]
    assert orm.execute(select(AuditEvent).where(AuditEvent.action == "indicators.export")).first()


def test_stix_validator_rejects_a_broken_indicator() -> None:
    bad = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": "indicator--not-a-uuid",
        "created": "x",
    }
    assert list(_object_validator("indicator").iter_errors(bad))


def test_campaigns_group_by_domain_and_rules_within_the_window(
    client: TestClient, orm: Session
) -> None:
    h = analyst(client)
    ids = [scan(client) for _ in range(3)]
    far = datetime.now(UTC) - timedelta(days=10)
    orm.execute(update(Scan).where(Scan.id == ids[2]).values(created_at=far))
    orm.commit()
    camps = client.get("/v1/workspace/campaigns", headers=h).json()
    shared = next(c for c in camps if c["basis"] == "shared_domain")
    assert shared["key"] == "kaspi-secure.top"
    assert shared["scans"] == 2
    assert set(shared["scan_ids"]) == set(ids[:2])
    assert any(c["basis"] == "same_rules" and "ASK_OTP_CODE" in c["key"] for c in camps)
    wide = client.get("/v1/workspace/campaigns", params={"window_hours": 720}, headers=h).json()
    assert next(c for c in wide if c["basis"] == "shared_domain")["scans"] == 3


def test_navigator_layer_counts_techniques(client: TestClient) -> None:
    h = analyst(client)
    scan(client)
    scan(client)
    layer = client.get("/v1/workspace/attack-layer", headers=h).json()
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    assert scores["T1598"] == 2
    assert "T1656" not in scores


# Admin and settings


def test_admin_pages_need_admin(client: TestClient) -> None:
    h = analyst(client)
    for path in ("/v1/admin/audit", "/v1/admin/health", "/v1/admin/users"):
        assert client.get(path, headers=h).status_code == 403
        assert client.get(path).status_code == 401


def test_audit_log_and_health(client: TestClient, keyed: None) -> None:
    admin = bearer(sign_in(client, make_key("admin", "admin@qazaqshield.test")))
    page = client.get("/v1/admin/audit", params={"action": "auth."}, headers=admin).json()
    assert page["total"] >= 1
    assert all(e["action"].startswith("auth.") for e in page["items"])
    health = client.get("/v1/admin/health", headers=admin).json()
    assert health["database"] == "ok"
    assert health["storage"]["enabled"] is True
    assert health["retention"]["content_days"] == 30
    assert health["migration"] == "9c4e2b7d1a55"
    assert health["rows"]["users"] == 1


def test_admin_changes_roles_but_not_their_own(client: TestClient, orm: Session) -> None:
    admin = bearer(sign_in(client, make_key("admin", "admin@qazaqshield.test")))
    member = sign_in(client, make_key("member", "m@qazaqshield.test"))
    users = {u["email"]: u["id"] for u in client.get("/v1/admin/users", headers=admin).json()}
    r = client.patch(
        f"/v1/admin/users/{users['m@qazaqshield.test']}", json={"role": "analyst"}, headers=admin
    )
    assert {u["email"]: u["role"] for u in r.json()}["m@qazaqshield.test"] == "analyst"
    r = client.patch(
        f"/v1/admin/users/{users['admin@qazaqshield.test']}", json={"role": "member"}, headers=admin
    )
    assert r.status_code == 422
    r = client.patch(
        f"/v1/admin/users/{users['m@qazaqshield.test']}", json={"is_active": False}, headers=admin
    )
    assert r.status_code == 200
    assert client.get("/v1/auth/me", headers=bearer(member)).status_code == 401
    assert orm.execute(select(AuditEvent).where(AuditEvent.action == "user.update")).first()


def test_own_api_keys_create_list_and_revoke(client: TestClient) -> None:
    key = make_key("member", "m@qazaqshield.test")
    h = bearer(sign_in(client, key))
    made = client.post("/v1/me/keys", json={"label": "laptop", "current_key": key}, headers=h)
    assert made.status_code == 201
    assert made.json()["token"].startswith("qs_")
    assert made.headers["cache-control"] == "no-store"
    token = made.json()["token"]
    assert client.get("/v1/auth/me", headers={"X-API-Key": token}).status_code == 200
    listed = client.get("/v1/me/keys", headers=h).json()
    new = next(k for k in listed if k["label"] == "laptop")
    assert "token" not in new
    assert new["last_used_at"] is not None
    assert client.delete(f"/v1/me/keys/{new['id']}", headers=h).status_code == 204
    assert client.get("/v1/auth/me", headers={"X-API-Key": token}).status_code == 401

    other = bearer(sign_in(client, make_key("member", "o@qazaqshield.test")))
    first = client.get("/v1/me/keys", headers=h).json()[-1]
    assert client.delete(f"/v1/me/keys/{first['id']}", headers=other).status_code == 404
    assert client.get("/v1/settings/retention", headers=h).json()["content_days"] == 30


def test_a_sign_in_alone_cannot_create_a_key(client: TestClient, orm: Session) -> None:
    key = make_key("analyst", "a@qazaqshield.test")
    other = make_key("member", "o@qazaqshield.test")
    h = bearer(sign_in(client, key))
    for body in (
        {"label": "persist"},
        {"label": "persist", "current_key": "qs_00000000_not-a-key"},
        {"label": "persist", "current_key": other},
    ):
        assert client.post("/v1/me/keys", json=body, headers=h).status_code == 403
    assert len(client.get("/v1/me/keys", headers=h).json()) == 1
    orm.expire_all()
    refused = orm.scalars(
        select(AuditEvent).where(AuditEvent.action == "api_key.create_refused")
    ).all()
    assert len(refused) == 3
    others = orm.scalars(select(ApiKey).join(User).where(User.email == "o@qazaqshield.test")).all()
    assert [k.last_used_at for k in others] == [None]


def test_revoking_a_key_revokes_the_keys_made_from_it(client: TestClient) -> None:
    key = make_key("analyst", "a@qazaqshield.test")
    h = bearer(sign_in(client, key))
    child = client.post(
        "/v1/me/keys", json={"label": "child", "current_key": key}, headers=h
    ).json()["token"]
    grandchild = client.post(
        "/v1/me/keys", json={"label": "grandchild"}, headers={"X-API-Key": child}
    ).json()["token"]
    for token in (child, grandchild):
        assert client.get("/v1/cases", headers={"X-API-Key": token}).status_code == 200
    root = next(k for k in client.get("/v1/me/keys", headers=h).json() if k["label"] == "test")
    assert (
        client.delete(f"/v1/me/keys/{root['id']}", headers={"X-API-Key": child}).status_code == 204
    )
    for token in (key, child, grandchild):
        assert client.get("/v1/cases", headers={"X-API-Key": token}).status_code == 401


def test_revoking_a_key_passes_through_keys_already_revoked_by_hand(
    client: TestClient, orm: Session
) -> None:
    root = make_key("analyst", "a@qazaqshield.test")
    h = {"X-API-Key": root}
    mid = client.post("/v1/me/keys", json={"label": "mid"}, headers=h).json()
    leaf = client.post(
        "/v1/me/keys", json={"label": "leaf"}, headers={"X-API-Key": mid["token"]}
    ).json()["token"]
    orm.execute(update(ApiKey).where(ApiKey.prefix == mid["prefix"]).values(revoked_at=func.now()))
    orm.commit()
    root_id = next(
        k["id"] for k in client.get("/v1/me/keys", headers=h).json() if k["label"] == "test"
    )
    assert client.delete(f"/v1/me/keys/{root_id}", headers=h).status_code == 204
    assert client.get("/v1/cases", headers={"X-API-Key": leaf}).status_code == 401


def test_signed_in_scan_belongs_to_the_user(client: TestClient, orm: Session) -> None:
    h = bearer(sign_in(client, make_key("member", "m@qazaqshield.test")))
    r = client.post("/v1/scans/message", json={"text": SCAM}, headers=h)
    assert r.status_code == 201
    assert r.json()["receipt"] is None
    owner = orm.execute(select(Scan.owner_id)).scalar_one()
    assert (
        owner == orm.execute(select(User.id).where(User.email == "m@qazaqshield.test")).scalar_one()
    )


# Demo data


def test_demo_data_is_marked_and_refused_in_production(
    orm: Session,
    db: None,
    stub_model,
    monkeypatch: pytest.MonkeyPatch,  # type: ignore[no-untyped-def]
) -> None:
    made = demo.load(orm, stub_model, count=60)
    orm.commit()
    assert made["scans"] == 60
    assert made["cases"] >= 1
    assert orm.execute(select(Scan).where(Scan.is_demo.is_(False))).first() is None
    ages = [datetime.now(UTC) - x for x in orm.execute(select(Scan.created_at)).scalars()]
    assert max(ages) > timedelta(days=3)
    assert max(ages) < timedelta(days=30)
    assert demo.clear(orm) == {"scans": 60, "cases": made["cases"]}
    orm.commit()

    monkeypatch.setattr(get_settings(), "env", "production")
    with pytest.raises(demo.ProductionError):
        demo.load(orm, stub_model, count=1)


def test_demo_cli_refuses_production(monkeypatch: pytest.MonkeyPatch) -> None:
    from qazaqshield import cli

    monkeypatch.setattr(get_settings(), "env", "production")
    with pytest.raises(SystemExit) as exc:
        cli.main(["demo-data"])
    assert exc.value.code == 2


def test_workspace_status_reports_demo_rows(client: TestClient, orm: Session, stub_model) -> None:  # type: ignore[no-untyped-def]
    h = analyst(client)
    assert client.get("/v1/workspace/status", headers=h).json()["demo_scans"] == 0
    demo.load(orm, stub_model, count=5)
    orm.commit()
    assert client.get("/v1/workspace/status", headers=h).json()["demo_scans"] == 5


# Size


@pytest.mark.parametrize("path", ["/v1/scans/message"])
def test_largest_message_is_assessed_within_two_seconds(
    client: TestClient, keyed: None, path: str
) -> None:
    body = ("Назовите код из SMS https://kaspi-secure.top/a?b=" + "ж" * 60 + " ") * 400
    body = body[:20_000]
    t0 = time.perf_counter()
    r = client.post(path, json={"text": body, "keep_for_review": True})
    assert r.status_code == 201
    assert time.perf_counter() - t0 < 2.0
