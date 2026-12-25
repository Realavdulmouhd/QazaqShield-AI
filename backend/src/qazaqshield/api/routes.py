from __future__ import annotations

import uuid
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import select, text, update

from qazaqshield.api import schemas as s
from qazaqshield.api.deps import (
    AdminCaller,
    AnalystCaller,
    CallerDep,
    DbSession,
    LimitedCaller,
    ModelDep,
    UserCaller,
)
from qazaqshield.db.models import ThreatIndicator
from qazaqshield.engine import attack
from qazaqshield.services import content, scans
from qazaqshield.services.threat_intel import normalize_indicator

router = APIRouter(prefix="/v1")


def _uid(caller: UserCaller) -> uuid.UUID:
    if caller.user_id is None:  # require_user guarantees this; keep the check explicit
        raise HTTPException(401, "authentication required")
    return caller.user_id


ops = APIRouter()

PROBLEM: dict[str, Any] = {"model": s.Problem, "content": {"application/problem+json": {}}}
COMMON: dict[int | str, dict[str, Any]] = {
    400: PROBLEM,
    401: PROBLEM,
    413: PROBLEM,
    422: PROBLEM,
    429: PROBLEM,
}


@router.post(
    "/scans/message",
    response_model=s.AssessmentOut,
    tags=["scans"],
    status_code=201,
    responses=COMMON,
    summary="Assess a message for phishing, fraud and social engineering",
)
def scan_message(
    body: s.MessageScanRequest, session: DbSession, caller: LimitedCaller, model: ModelDep
) -> s.AssessmentOut:
    """The text is analysed in memory and discarded unless keep_for_review is set. The
    stored scan record holds a keyed fingerprint, the category, risk level and indicator
    codes, and expires after the retention period."""
    try:
        return scans.scan_message(
            session, body.text, body.locale, model, caller.user_id, body.keep_for_review
        )
    except content.StorageUnavailableError as exc:
        raise HTTPException(503, "message storage is not configured") from exc


@router.post(
    "/scans/url",
    response_model=s.AssessmentOut,
    tags=["scans"],
    status_code=201,
    responses=COMMON,
    summary="Static analysis of one URL (the URL is not opened)",
)
def scan_url(body: s.UrlScanRequest, session: DbSession, caller: LimitedCaller) -> s.AssessmentOut:
    return scans.scan_url(session, body.url, body.locale, caller.user_id)


@router.get(
    "/scans",
    response_model=s.Page[s.ScanSummary],
    tags=["history"],
    responses=COMMON,
    summary="Your scan history (newest first)",
)
def list_scans(
    session: DbSession,
    caller: UserCaller,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
    risk: Literal["low", "medium", "high", "critical"] | None = None,
) -> s.Page[s.ScanSummary]:
    uid = _uid(caller)
    try:
        return scans.list_scans(session, uid, limit, cursor, risk)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get(
    "/scans/{scan_id}",
    response_model=s.ScanSummary,
    tags=["history"],
    responses=COMMON | {404: PROBLEM},
)
def get_scan(scan_id: uuid.UUID, session: DbSession, caller: UserCaller) -> s.ScanSummary:
    uid = _uid(caller)
    try:
        return scans.get_scan(session, scan_id, uid, caller.role == "admin")
    except scans.NotFoundError as exc:
        raise HTTPException(404, "scan not found") from exc


@router.post(
    "/scans/{scan_id}/feedback",
    response_model=s.FeedbackOut,
    tags=["feedback"],
    status_code=201,
    responses=COMMON | {404: PROBLEM, 409: PROBLEM},
    summary="Report a false positive, false negative or wrong category",
)
def feedback(
    scan_id: uuid.UUID, body: s.FeedbackRequest, session: DbSession, caller: LimitedCaller
) -> s.FeedbackOut:
    try:
        out = scans.add_feedback(session, scan_id, body, caller.user_id)
    except scans.NotFoundError as exc:
        raise HTTPException(404, "scan not found") from exc
    except scans.ConflictError as exc:
        raise HTTPException(409, "feedback already recorded for this scan") from exc
    scans.audit(
        session,
        "feedback.create",
        caller.user_id,
        str(scan_id),
        caller.ip_pseudonym,
        verdict=body.verdict,
    )
    return out


@router.get(
    "/model",
    response_model=s.ModelInfoOut,
    tags=["transparency"],
    summary="Active model version and its published evaluation",
)
def model_info(model: ModelDep) -> s.ModelInfoOut:
    if model is None:
        raise HTTPException(503, "model not loaded")
    m = model.manifest
    return s.ModelInfoOut(
        name=m["name"],
        version=m["version"],
        sha256=m["sha256"],
        system=m.get("system"),
        fusion=m.get("fusion"),
        data=m["data"],
        evaluation=m["evaluation"],
    )


@router.get(
    "/attack",
    response_model=s.AttackMapOut,
    tags=["transparency"],
    summary="The ATT&CK techniques each rule and link finding maps to",
)
def attack_map() -> s.AttackMapOut:
    return s.AttackMapOut(
        attack_version=attack.ATTACK_VERSION,
        techniques=[
            {"id": k, "name": v, "url": attack.technique_url(k)}
            for k, v in sorted(attack.TECHNIQUES.items())
        ],
        rules={k: list(v) for k, v in sorted(attack.RULE_TECHNIQUES.items())},
        link_findings={k: list(v) for k, v in sorted(attack.URL_FINDINGS.items())},
    )


@router.get("/admin/stats", response_model=s.StatsOut, tags=["admin"], responses=COMMON)
def admin_stats(
    session: DbSession,
    caller: AnalystCaller,
    model: ModelDep,
    days: Annotated[int, Query(ge=1, le=365)] = 30,
) -> s.StatsOut:
    return scans.stats(session, days, model)


@router.post(
    "/admin/threat-indicators",
    response_model=s.ThreatIndicatorOut,
    tags=["admin"],
    status_code=201,
    responses=COMMON,
)
def add_indicator(
    body: s.ThreatIndicatorIn, session: DbSession, caller: AdminCaller
) -> s.ThreatIndicatorOut:
    value = normalize_indicator(body.kind, body.value)
    row = session.execute(
        select(ThreatIndicator).where(
            ThreatIndicator.kind == body.kind,
            ThreatIndicator.value == value,
            ThreatIndicator.source == body.source,
        )
    ).scalar_one_or_none()
    if row is None:
        row = ThreatIndicator(
            kind=body.kind,
            value=value,
            source=body.source,
            threat_type=body.threat_type,
            confidence=body.confidence,
            active=True,
        )
        session.add(row)
    else:
        row.active, row.confidence, row.threat_type = True, body.confidence, body.threat_type
    session.flush()
    scans.audit(
        session,
        "threat_indicator.upsert",
        caller.user_id,
        f"{body.kind}:{row.id}",
        caller.ip_pseudonym,
        source=body.source,
    )
    return s.ThreatIndicatorOut.model_validate(row, from_attributes=True)


@router.delete(
    "/admin/threat-indicators/{indicator_id}",
    status_code=204,
    tags=["admin"],
    responses=COMMON | {404: PROBLEM},
)
def deactivate_indicator(indicator_id: int, session: DbSession, caller: AdminCaller) -> Response:
    res = session.execute(
        update(ThreatIndicator).where(ThreatIndicator.id == indicator_id).values(active=False)
    )
    if not scans.rowcount(res):
        raise HTTPException(404, "indicator not found")
    scans.audit(
        session,
        "threat_indicator.deactivate",
        caller.user_id,
        str(indicator_id),
        caller.ip_pseudonym,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@ops.get("/health/live", tags=["ops"])
def live() -> dict[str, str]:
    return {"status": "ok"}


@ops.get("/health/ready", tags=["ops"], responses={503: PROBLEM})
def ready(request: Request, session: DbSession) -> dict[str, object]:
    try:
        session.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(503, "database unavailable") from exc
    model = request.app.state.model
    return {
        "status": "ok",
        "database": "ok",
        "model": model.version if model else "unavailable (rules-only mode)",
    }


@ops.get("/metrics", tags=["ops"], include_in_schema=False)
def metrics(caller: CallerDep, request: Request) -> Response:
    # Metrics expose no user data, but restrict them to admins or the private network.
    if caller.role != "admin" and not request.app.state.metrics_public:
        raise HTTPException(403, "forbidden")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
