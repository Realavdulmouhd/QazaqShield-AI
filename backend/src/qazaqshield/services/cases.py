"""Cases: one or more scans an analyst is investigating, with a status, a severity, an
assignee and a timeline. A kept message can be read only through a case that holds
its scan, and every read is written to the audit log and the case timeline."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from qazaqshield.api import schemas as s
from qazaqshield.db.models import Case, CaseEvent, CaseScan, Scan, User
from qazaqshield.engine.i18n import Locale
from qazaqshield.engine.pipeline import assess_message
from qazaqshield.services import content, scans, workspace

RANK = {lvl: n for n, lvl in enumerate(workspace.RISK_ORDER)}


class NotFoundError(Exception):
    pass


class InvalidError(Exception):
    pass


def _emails(session: Session, ids: set[uuid.UUID | None]) -> dict[uuid.UUID, str]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = session.execute(select(User.id, User.email).where(User.id.in_(wanted))).all()
    return {k: v for k, v in rows}


def _scans(session: Session, ids: list[uuid.UUID]) -> list[Scan]:
    found = list(session.execute(select(Scan).where(Scan.id.in_(ids))).scalars())
    if len(found) != len(set(ids)):
        raise InvalidError("unknown scan id")
    return found


def _event(
    case: Case,
    kind: str,
    actor: uuid.UUID | None,
    body: str | None = None,
    **details: object,
) -> None:
    case.events.append(CaseEvent(kind=kind, actor_id=actor, body=body, details=details))


def create(session: Session, req: s.CaseCreate, actor: uuid.UUID | None) -> uuid.UUID:
    found = _scans(session, req.scan_ids)
    severity: str = req.severity or max((x.risk_level for x in found), key=RANK.__getitem__)
    now = datetime.now(UTC)
    case = Case(
        title=req.title,
        severity=severity,
        status="new",
        created_by=actor,
        created_at=now,
        updated_at=now,
        is_demo=all(x.is_demo for x in found),
    )
    session.add(case)
    _event(case, "created", actor, severity=severity)
    for x in found:
        case.scans.append(CaseScan(scan_id=x.id, added_at=now))
        _event(case, "scan_added", actor, scan_id=str(x.id))
    session.flush()
    return case.id


def _summary(case: Case, emails: dict[uuid.UUID, str], scan_count: int) -> dict[str, object]:
    return {
        "id": case.id,
        "title": case.title,
        "status": case.status,
        "severity": case.severity,
        "assignee": emails.get(case.assignee_id) if case.assignee_id else None,
        "scan_count": scan_count,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
        "is_demo": case.is_demo,
    }


def list_cases(
    session: Session,
    status: str | None,
    assignee: uuid.UUID | None,
    page: int,
    page_size: int,
) -> s.NumberedPage[s.CaseSummary]:
    q = select(Case)
    if status:
        q = q.where(Case.status == status)
    if assignee:
        q = q.where(Case.assignee_id == assignee)
    total = int(session.execute(select(func.count()).select_from(q.subquery())).scalar_one())
    rows = list(
        session.execute(
            q.order_by(Case.updated_at.desc(), Case.id)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).scalars()
    )
    counts = dict(
        session.execute(
            select(CaseScan.case_id, func.count())
            .where(CaseScan.case_id.in_([c.id for c in rows]))
            .group_by(CaseScan.case_id)
        ).all()
    )
    emails = _emails(session, {c.assignee_id for c in rows})
    return s.NumberedPage[s.CaseSummary](
        items=[
            s.CaseSummary.model_validate(_summary(c, emails, counts.get(c.id, 0))) for c in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
    )


def _load(session: Session, case_id: uuid.UUID) -> Case:
    case = session.get(Case, case_id, options=[selectinload(Case.scans), selectinload(Case.events)])
    if case is None:
        raise NotFoundError
    return case


def get(session: Session, case_id: uuid.UUID) -> s.CaseOut:
    case = _load(session, case_id)
    linked = list(
        session.execute(
            select(Scan)
            .where(Scan.id.in_([x.scan_id for x in case.scans]))
            .options(selectinload(Scan.indicators))
            .order_by(Scan.created_at)
        ).scalars()
    )
    emails = _emails(session, {case.assignee_id} | {e.actor_id for e in case.events})
    return s.CaseOut.model_validate(
        {
            **_summary(case, emails, len(linked)),
            "scans": workspace._rows(session, linked),
            "events": [
                s.CaseEventOut(
                    id=e.id,
                    kind=e.kind,
                    actor=emails.get(e.actor_id) if e.actor_id else None,
                    body=e.body,
                    details=e.details,
                    created_at=e.created_at,
                )
                for e in case.events
            ],
        }
    )


def update(
    session: Session, case_id: uuid.UUID, req: s.CaseUpdate, actor: uuid.UUID | None
) -> None:
    case = _load(session, case_id)
    if req.status and req.status != case.status:
        _event(case, "status", actor, before=case.status, after=req.status)
        case.status = req.status
    if req.severity and req.severity != case.severity:
        _event(case, "severity", actor, before=case.severity, after=req.severity)
        case.severity = req.severity
    if req.unassign and req.assignee_id:
        raise InvalidError("send assignee_id or unassign, not both")
    if req.assignee_id and req.assignee_id != case.assignee_id:
        user = session.get(User, req.assignee_id)
        if user is None or not user.is_active or user.role not in ("admin", "analyst"):
            raise InvalidError("assignee must be an active analyst or admin")
        _event(case, "assignee", actor, assignee_id=str(user.id))
        case.assignee_id = user.id
    if req.unassign and case.assignee_id is not None:
        _event(case, "assignee", actor, assignee_id=None)
        case.assignee_id = None
    case.updated_at = datetime.now(UTC)


def add_note(session: Session, case_id: uuid.UUID, body: str, actor: uuid.UUID | None) -> None:
    case = _load(session, case_id)
    _event(case, "note", actor, body=body)
    case.updated_at = datetime.now(UTC)


def add_scans(
    session: Session, case_id: uuid.UUID, ids: list[uuid.UUID], actor: uuid.UUID | None
) -> None:
    case = _load(session, case_id)
    have = {x.scan_id for x in case.scans}
    now = datetime.now(UTC)
    for x in _scans(session, ids):
        if x.id in have:
            continue
        case.scans.append(CaseScan(scan_id=x.id, added_at=now))
        _event(case, "scan_added", actor, scan_id=str(x.id))
    case.updated_at = now


def read_message(
    session: Session,
    case_id: uuid.UUID,
    scan_id: uuid.UUID,
    actor: uuid.UUID | None,
    ip_pseudonym: str | None,
    locale: Locale,
) -> s.StoredMessageOut:
    case = _load(session, case_id)
    if scan_id not in {x.scan_id for x in case.scans}:
        raise NotFoundError
    kept = content.read(session, scan_id)
    if kept is None:
        raise NotFoundError
    text, until = kept
    # Audited before the text leaves the service, in the same transaction.
    scans.audit(
        session, "stored_message.view", actor, str(scan_id), ip_pseudonym, case_id=str(case_id)
    )
    _event(case, "message_viewed", actor, scan_id=str(scan_id))
    a = assess_message(text, model=None, locale=locale)
    return s.StoredMessageOut(
        scan_id=scan_id,
        text=text,
        analysed_text=a.analysed_text or text,
        kept_until=until,
        indicators=[
            s.IndicatorOut(
                code=i.code,
                source=i.source,
                severity=i.severity,
                weight=i.weight,
                title=i.title,
                evidence=i.evidence,
                span=i.span,
                attack_techniques=list(i.attack),
            )
            for i in a.indicators
            if i.source in ("rule", "normalization")
        ],
    )
