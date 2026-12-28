"""Analyst workspace endpoints. Reads need the analyst or admin role, admin pages need
admin, and a user's own API keys need only a sign-in."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response

from qazaqshield.api import schemas as s
from qazaqshield.api.deps import (
    AdminCaller,
    AnalystCaller,
    DbSession,
    LimitedCaller,
    ModelDep,
    UserCaller,
)
from qazaqshield.config import get_settings
from qazaqshield.engine.i18n import Locale
from qazaqshield.services import admin, auth, cases, content, scans, workspace

router = APIRouter(prefix="/v1")

PROBLEM: dict[str, Any] = {"model": s.Problem, "content": {"application/problem+json": {}}}
READ: dict[int | str, dict[str, Any]] = {401: PROBLEM, 403: PROBLEM, 422: PROBLEM}
ONE: dict[int | str, dict[str, Any]] = {**READ, 404: PROBLEM}

Page = Annotated[int, Query(ge=1, le=10_000)]
PageSize = Annotated[int, Query(ge=1, le=100)]
Days = Annotated[int, Query(ge=1, le=365)]
Demo = Annotated[bool | None, Query(description="Only demo rows (true) or only real rows (false).")]


@router.get("/workspace/status", response_model=s.StatusOut, tags=["workspace"], responses=READ)
def status(session: DbSession, caller: AnalystCaller) -> s.StatusOut:
    n_scans, n_cases = workspace.demo_counts(session)
    return s.StatusOut(
        demo_scans=n_scans, demo_cases=n_cases, storage_enabled=content.storage_enabled()
    )


@router.get("/workspace/overview", response_model=s.OverviewOut, tags=["workspace"], responses=READ)
def overview(
    session: DbSession,
    caller: AnalystCaller,
    model: ModelDep,
    days: Days = 30,
    locale: Locale = "en",
) -> s.OverviewOut:
    return workspace.overview(session, model, days, locale)


@router.get(
    "/workspace/scans",
    response_model=s.NumberedPage[s.WorkspaceScan],
    tags=["workspace"],
    responses=READ,
)
def scan_table(
    session: DbSession,
    caller: AnalystCaller,
    page: Page = 1,
    page_size: PageSize = 25,
    sort: Literal["created_at", "risk_score"] = "created_at",
    order: Literal["asc", "desc"] = "desc",
    risk: Annotated[list[s.RiskLevel] | None, Query()] = None,
    kind: Literal["message", "url"] | None = None,
    language: Annotated[str | None, Query(max_length=8)] = None,
    category: Annotated[str | None, Query(max_length=40)] = None,
    code: Annotated[str | None, Query(max_length=64)] = None,
    domain: Annotated[str | None, Query(max_length=253)] = None,
    demo: Demo = None,
    kept: bool | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> s.NumberedPage[s.WorkspaceScan]:
    f = workspace.ScanFilter(
        risk=tuple(risk or ()),
        kind=kind,
        language=language,
        category=category,
        code=code,
        domain=domain.lower() if domain else None,
        demo=demo,
        kept=kept,
        since=since,
        until=until,
    )
    return workspace.list_scans(session, f, sort, order, page, page_size)


@router.get(
    "/workspace/scans/{scan_id}", response_model=s.ScanDetail, tags=["workspace"], responses=ONE
)
def scan_detail(
    scan_id: uuid.UUID, session: DbSession, caller: AnalystCaller, locale: Locale = "en"
) -> s.ScanDetail:
    try:
        return workspace.scan_detail(session, scan_id, locale)
    except workspace.NotFoundError as exc:
        raise HTTPException(404, "scan not found") from exc


@router.get(
    "/workspace/indicators",
    response_model=list[s.IndicatorRow],
    tags=["workspace"],
    responses=READ,
)
def indicators(
    session: DbSession,
    caller: AnalystCaller,
    days: Days = 30,
    domain: Annotated[str | None, Query(max_length=253)] = None,
    min_risk: s.RiskLevel | None = None,
    demo: Demo = None,
    feeds: bool = True,
) -> list[s.IndicatorRow]:
    return workspace.indicators(
        session,
        days=days,
        domain=domain.lower() if domain else None,
        min_risk=min_risk,
        demo=demo,
        include_feeds=feeds,
    )


@router.get(
    "/workspace/indicators/stix",
    tags=["workspace"],
    responses={**READ, 200: {"content": {"application/stix+json;version=2.1": {}}}},
    summary="STIX 2.1 bundle of the indicators, one domain or a filtered set",
)
def stix(
    session: DbSession,
    caller: AnalystCaller,
    _limit: LimitedCaller,
    days: Days = 30,
    domain: Annotated[str | None, Query(max_length=253)] = None,
    min_risk: s.RiskLevel | None = None,
    demo: Demo = None,
    feeds: bool = True,
) -> Response:
    rows = workspace.indicators(
        session,
        days=days,
        domain=domain.lower() if domain else None,
        min_risk=min_risk,
        demo=demo,
        include_feeds=feeds,
    )
    scans.audit(
        session,
        "indicators.export",
        caller.user_id,
        None,
        caller.ip_pseudonym,
        count=len(rows),
        days=days,
        domain=domain,
        min_risk=min_risk,
        demo=demo,
        feeds=feeds,
    )
    return Response(
        workspace.to_json(workspace.stix_bundle(rows)),
        media_type="application/stix+json;version=2.1",
        headers={"Content-Disposition": 'attachment; filename="qazaqshield-indicators.json"'},
    )


@router.get(
    "/workspace/campaigns", response_model=list[s.CampaignOut], tags=["workspace"], responses=READ
)
def campaign_list(
    session: DbSession,
    caller: AnalystCaller,
    _limit: LimitedCaller,
    days: Days = 30,
    window_hours: Annotated[int, Query(ge=1, le=720)] = 72,
    demo: Demo = None,
) -> list[s.CampaignOut]:
    return workspace.campaigns(session, days=days, window_hours=window_hours, demo=demo)


@router.get(
    "/workspace/attack-layer",
    tags=["workspace"],
    responses=READ,
    summary="ATT&CK Navigator layer of the techniques seen in scans",
)
def attack_layer(
    session: DbSession, caller: AnalystCaller, _limit: LimitedCaller, days: Days = 30
) -> Response:
    scans.audit(
        session, "attack_layer.export", caller.user_id, None, caller.ip_pseudonym, days=days
    )
    return Response(
        workspace.to_json(workspace.navigator_layer(session, days)),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="qazaqshield-attack-layer.json"'},
    )


@router.get(
    "/workspace/search", response_model=list[s.SearchHit], tags=["workspace"], responses=READ
)
def search(
    session: DbSession,
    caller: AnalystCaller,
    q: Annotated[str, Query(min_length=1, max_length=253)],
) -> list[s.SearchHit]:
    return workspace.search(session, q)


@router.get(
    "/workspace/assignees", response_model=list[s.SearchHit], tags=["cases"], responses=READ
)
def assignees(session: DbSession, caller: AnalystCaller) -> list[s.SearchHit]:
    """Active analysts and admins, the people a case can be assigned to."""
    return [
        s.SearchHit(kind="user", id=str(u.id), label=u.email)
        for u in admin.users(session)
        if u.is_active and u.role in ("admin", "analyst")
    ]


def _case_errors(exc: Exception) -> HTTPException:
    if isinstance(exc, cases.NotFoundError):
        return HTTPException(404, "case not found")
    return HTTPException(422, str(exc))


@router.get("/cases", response_model=s.NumberedPage[s.CaseSummary], tags=["cases"], responses=READ)
def case_list(
    session: DbSession,
    caller: AnalystCaller,
    status: s.CaseStatus | None = None,
    assignee: uuid.UUID | None = None,
    mine: bool = False,
    page: Page = 1,
    page_size: PageSize = 25,
) -> s.NumberedPage[s.CaseSummary]:
    return cases.list_cases(session, status, caller.user_id if mine else assignee, page, page_size)


@router.post("/cases", response_model=s.CaseOut, status_code=201, tags=["cases"], responses=READ)
def case_create(
    body: s.CaseCreate, session: DbSession, caller: AnalystCaller, _limit: LimitedCaller
) -> s.CaseOut:
    try:
        case_id = cases.create(session, body, caller.user_id)
    except cases.InvalidError as exc:
        raise _case_errors(exc) from exc
    scans.audit(
        session,
        "case.create",
        caller.user_id,
        str(case_id),
        caller.ip_pseudonym,
        scan_ids=[str(x) for x in body.scan_ids],
    )
    return cases.get(session, case_id)


@router.get("/cases/{case_id}", response_model=s.CaseOut, tags=["cases"], responses=ONE)
def case_get(case_id: uuid.UUID, session: DbSession, caller: AnalystCaller) -> s.CaseOut:
    try:
        return cases.get(session, case_id)
    except cases.NotFoundError as exc:
        raise _case_errors(exc) from exc


@router.patch("/cases/{case_id}", response_model=s.CaseOut, tags=["cases"], responses=ONE)
def case_update(
    case_id: uuid.UUID,
    body: s.CaseUpdate,
    session: DbSession,
    caller: AnalystCaller,
    _limit: LimitedCaller,
) -> s.CaseOut:
    try:
        cases.update(session, case_id, body, caller.user_id)
    except (cases.NotFoundError, cases.InvalidError) as exc:
        raise _case_errors(exc) from exc
    scans.audit(
        session,
        "case.update",
        caller.user_id,
        str(case_id),
        caller.ip_pseudonym,
        **body.model_dump(exclude_none=True, mode="json"),
    )
    return cases.get(session, case_id)


@router.post(
    "/cases/{case_id}/notes",
    response_model=s.CaseOut,
    status_code=201,
    tags=["cases"],
    responses=ONE,
)
def case_note(
    case_id: uuid.UUID,
    body: s.CaseNote,
    session: DbSession,
    caller: AnalystCaller,
    _limit: LimitedCaller,
) -> s.CaseOut:
    try:
        cases.add_note(session, case_id, body.body, caller.user_id)
    except cases.NotFoundError as exc:
        raise _case_errors(exc) from exc
    # The note itself stays on the case timeline; the log records only that one was written.
    scans.audit(session, "case.note", caller.user_id, str(case_id), caller.ip_pseudonym)
    return cases.get(session, case_id)


@router.post("/cases/{case_id}/scans", response_model=s.CaseOut, tags=["cases"], responses=ONE)
def case_add_scans(
    case_id: uuid.UUID,
    body: s.CaseScansAdd,
    session: DbSession,
    caller: AnalystCaller,
    _limit: LimitedCaller,
) -> s.CaseOut:
    try:
        cases.add_scans(session, case_id, body.scan_ids, caller.user_id)
    except (cases.NotFoundError, cases.InvalidError) as exc:
        raise _case_errors(exc) from exc
    scans.audit(
        session,
        "case.scans_add",
        caller.user_id,
        str(case_id),
        caller.ip_pseudonym,
        scan_ids=[str(x) for x in body.scan_ids],
    )
    return cases.get(session, case_id)


@router.get(
    "/cases/{case_id}/scans/{scan_id}/message",
    response_model=s.StoredMessageOut,
    tags=["cases"],
    responses={**ONE, 503: PROBLEM},
    summary="Read a message its sender asked to keep. Every read is audited.",
)
def case_message(
    case_id: uuid.UUID,
    scan_id: uuid.UUID,
    session: DbSession,
    caller: AnalystCaller,
    response: Response,
    _limit: LimitedCaller,
    locale: Locale = "en",
) -> s.StoredMessageOut:
    try:
        out = cases.read_message(
            session, case_id, scan_id, caller.user_id, caller.ip_pseudonym, locale
        )
    except cases.NotFoundError as exc:
        raise HTTPException(404, "no kept message for this scan on this case") from exc
    except content.StorageUnavailableError as exc:
        raise HTTPException(503, "message storage is not configured") from exc
    except content.UnreadableError as exc:
        raise HTTPException(503, "kept message cannot be read with the current key") from exc
    response.headers["Cache-Control"] = "no-store"
    return out


@router.get(
    "/admin/audit", response_model=s.NumberedPage[s.AuditOut], tags=["admin"], responses=READ
)
def audit_log(
    session: DbSession,
    caller: AdminCaller,
    action: Annotated[str | None, Query(max_length=64)] = None,
    actor: Annotated[str | None, Query(max_length=320)] = None,
    since: datetime | None = None,
    page: Page = 1,
    page_size: PageSize = 50,
) -> s.NumberedPage[s.AuditOut]:
    return admin.audit_log(session, action, actor, since, page, page_size)


@router.get("/admin/health", response_model=s.HealthOut, tags=["admin"], responses=READ)
def health(
    request: Request, session: DbSession, caller: AdminCaller, model: ModelDep
) -> s.HealthOut:
    return admin.health(session, model, request.app.state.limiter)


@router.get("/admin/users", response_model=list[s.UserOut], tags=["admin"], responses=READ)
def users(session: DbSession, caller: AdminCaller) -> list[s.UserOut]:
    return admin.users(session)


@router.patch(
    "/admin/users/{user_id}", response_model=list[s.UserOut], tags=["admin"], responses=ONE
)
def user_update(
    user_id: uuid.UUID, body: s.UserUpdate, session: DbSession, caller: AdminCaller
) -> list[s.UserOut]:
    actor = caller.user_id
    if actor is None:  # require_role guarantees this
        raise HTTPException(401, "authentication required")
    try:
        changed = admin.update_user(session, user_id, body, actor)
    except admin.NotFoundError as exc:
        raise HTTPException(404, "user not found") from exc
    except admin.InvalidError as exc:
        raise HTTPException(422, str(exc)) from exc
    if changed:
        scans.audit(session, "user.update", actor, str(user_id), caller.ip_pseudonym, **changed)
    return admin.users(session)


def _me(caller: UserCaller) -> uuid.UUID:
    if caller.user_id is None:  # require_user guarantees this
        raise HTTPException(401, "authentication required")
    return caller.user_id


@router.get("/me/keys", response_model=list[s.KeyOut], tags=["settings"], responses=READ)
def keys(session: DbSession, caller: UserCaller) -> list[s.KeyOut]:
    return admin.my_keys(session, _me(caller))


@router.post(
    "/me/keys", response_model=s.KeyCreated, status_code=201, tags=["settings"], responses=READ
)
def key_create(
    body: s.KeyCreate,
    session: DbSession,
    caller: UserCaller,
    response: Response,
    _limit: LimitedCaller,
) -> s.KeyCreated:
    parent = caller.key_id
    if caller.login_id is not None:
        # A browser session alone cannot mint a key that outlives it: the user proves
        # they still hold one of their keys, and the new key hangs off that one.
        found = auth.find_key(session, body.current_key, touch=False) if body.current_key else None
        if found is None or found[1].id != caller.user_id:
            scans.audit(
                session, "api_key.create_refused", caller.user_id, None, caller.ip_pseudonym
            )
            # The error rolls the request's transaction back; the refusal must stay logged.
            session.commit()
            raise HTTPException(403, "enter one of your current API keys to create another")
        parent = found[0].id
    if parent is None:
        raise HTTPException(401, "authentication required")
    try:
        created = admin.create_key(session, _me(caller), body.label, parent)
    except admin.InvalidError as exc:
        raise HTTPException(422, str(exc)) from exc
    scans.audit(
        session,
        "api_key.create",
        caller.user_id,
        str(created.id),
        caller.ip_pseudonym,
        key_prefix=created.prefix,
    )
    response.headers["Cache-Control"] = "no-store"
    return created


@router.delete("/me/keys/{key_id}", status_code=204, tags=["settings"], responses=ONE)
def key_revoke(key_id: uuid.UUID, session: DbSession, caller: UserCaller) -> Response:
    try:
        admin.revoke_key(session, _me(caller), key_id)
    except admin.NotFoundError as exc:
        raise HTTPException(404, "key not found") from exc
    scans.audit(session, "api_key.revoke", caller.user_id, str(key_id), caller.ip_pseudonym)
    return Response(status_code=204)


@router.get("/settings/retention", tags=["settings"], responses=READ)
def retention(caller: UserCaller) -> dict[str, int]:
    cfg = get_settings()
    return {
        "scan_days": cfg.scan_retention_days,
        "content_days": cfg.content_retention_days,
        "audit_days": cfg.audit_retention_days,
    }
