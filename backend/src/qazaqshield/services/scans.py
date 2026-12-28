"""Scan use-cases: assess, persist (without content), list, feedback, purge, stats.

Route handlers call these functions; they never touch the model or SQL directly.
"""

from __future__ import annotations

import base64
import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import Date, cast, delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, selectinload

from qazaqshield.api import schemas as s
from qazaqshield.config import get_settings
from qazaqshield.db.models import (
    AuditEvent,
    Feedback,
    ModelVersion,
    Scan,
    ScanIndicator,
    WebLogin,
)
from qazaqshield.engine.i18n import (
    INDICATORS,
    LIMITATIONS,
    RECOMMENDATIONS,
    Locale,
    finding_text,
    t,
)
from qazaqshield.engine.normalize import normalize
from qazaqshield.engine.pipeline import DEFAULT_FUSION, Assessment, assess_message, risk_level
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.services import content
from qazaqshield.services.crypto import generate_receipt, keyed_digest
from qazaqshield.services.threat_intel import make_lookup
from qazaqshield.urlintel.analyzer import UrlAnalysis, analyze_url


class NotFoundError(Exception):
    pass


class ForbiddenError(Exception):
    pass


class ConflictError(Exception):
    pass


def _model_version_id(session: Session, model: LoadedModel | None) -> int | None:
    """Register the loaded model once. Concurrent first scans race on the insert,
    so the insert ignores a conflict and the row is read back afterwards."""
    if model is None:
        return None
    ev = model.manifest.get("evaluation", {}).get("results", {})
    primary = model.manifest.get("system")
    session.execute(
        pg_insert(ModelVersion)
        .values(
            name=model.name,
            version=model.version,
            sha256=model.sha256,
            data_kind=str(model.manifest.get("data", {}).get("kind", "unknown")),
            metrics={"system": primary, "cv": ev.get(primary, {}) if primary else {}},
        )
        .on_conflict_do_nothing(index_elements=["name", "version"])
    )
    return session.execute(
        select(ModelVersion.id).where(
            ModelVersion.name == model.name, ModelVersion.version == model.version
        )
    ).scalar_one()


def url_out(u: UrlAnalysis, locale: Locale) -> s.UrlOut:
    return s.UrlOut(
        input=u.input,
        normalized=u.normalized,
        host=u.host,
        host_unicode=u.host_unicode,
        registrable_domain=u.registrable_domain,
        score=u.score,
        official_brand=u.official_brand,
        impersonated_brand=u.impersonated_brand,
        findings=[
            s.UrlFindingOut(
                code=f.code,
                severity=f.severity,
                weight=f.weight,
                detail=finding_text(f.code, f.args, locale),
                evidence=f.evidence,
            )
            for f in u.findings
        ],
        threat_intel_matches=[
            {
                "source": m.source,
                "indicator": m.indicator,
                "kind": m.kind,
                "first_seen": m.first_seen,
            }
            for m in u.threat_matches
        ],
    )


def _persist(
    session: Session,
    *,
    kind: str,
    fingerprint_source: str,
    a_category: str,
    level: str,
    score: float,
    confidence: float | None,
    language: str,
    urls: list[UrlAnalysis],
    components: dict[str, float],
    indicators: list[tuple[str, str, str, float]],
    owner_id: uuid.UUID | None,
    model: LoadedModel | None,
    now: datetime | None = None,
    is_demo: bool = False,
) -> tuple[Scan, str | None]:
    settings = get_settings()
    receipt, receipt_digest = (None, None) if owner_id else generate_receipt()
    now = now or datetime.now(UTC)
    scan = Scan(
        kind=kind,
        owner_id=owner_id,
        receipt_digest=receipt_digest,
        content_fingerprint=keyed_digest(fingerprint_source, "content"),
        language=language,
        category=a_category,
        risk_level=level,
        risk_score=score,
        model_confidence=confidence,
        url_count=len(urls),
        registrable_domains=sorted({u.registrable_domain for u in urls if u.registrable_domain})[
            :20
        ],
        components=components,
        model_version_id=_model_version_id(session, model),
        created_at=now,
        expires_at=now + timedelta(days=settings.scan_retention_days),
        is_demo=is_demo,
    )
    scan.indicators = [
        ScanIndicator(code=c, source=src, severity=sev, weight=w) for c, src, sev, w in indicators
    ]
    session.add(scan)
    session.flush()
    return scan, receipt


def stored_indicators(a: Assessment) -> list[tuple[str, str, str, float]]:
    """The indicator codes kept for a message scan. URL_RISK sums up a link in the
    reply; the stored row also keeps each finding behind it, so the workspace can show
    link findings and map them to ATT&CK without the URL itself."""
    rows: list[tuple[str, str, str, float]] = [
        (i.code, i.source, i.severity, i.weight) for i in a.indicators
    ]
    seen = {(code, source) for code, source, _, _ in rows}
    for u in a.urls:
        if u.score < 0.25 and not u.threat_matches:
            continue
        for f in u.findings:
            if f.weight > 0 and (f.code, "url") not in seen:
                seen.add((f.code, "url"))
                rows.append((f.code, "url", f.severity, f.weight))
    return rows


def scan_message(
    session: Session,
    text: str,
    locale: Locale,
    model: LoadedModel | None,
    owner_id: uuid.UUID | None,
    keep_for_review: bool = False,
) -> s.AssessmentOut:
    # Refuse before any work, so a request to keep text never ends with a scan that
    # silently kept nothing.
    if keep_for_review and not content.storage_enabled():
        raise content.StorageUnavailableError
    a: Assessment = assess_message(
        text, model=model, threat_lookup=make_lookup(session), locale=locale
    )
    scan, receipt = _persist(
        session,
        kind="message",
        fingerprint_source=normalize(text).text,
        a_category=a.category,
        level=a.risk_level,
        score=a.risk_score,
        confidence=a.model_confidence,
        language=a.language.language,
        urls=a.urls,
        # The weight is stored so the scan page can show the formula that produced the
        # score; -1 means no model ran, as for model_p_non_benign.
        components={**a.components, "model_weight": a.model_weight or -1.0},
        indicators=stored_indicators(a),
        owner_id=owner_id,
        model=model,
    )
    if keep_for_review:
        content.keep(session, scan.id, text, scan.expires_at)
    return s.AssessmentOut(
        scan_id=scan.id,
        receipt=receipt,
        kind="message",
        category=a.category,
        risk_level=a.risk_level,
        risk_score=a.risk_score,
        model_confidence=a.model_confidence,
        category_scores=a.category_scores,
        components=a.components,
        language=s.LanguageOut(
            detected=a.language.language,
            distribution=a.language.distribution,
            evidence_share=a.language.confidence,
            is_mixed=a.language.is_mixed,
        ),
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
        ],
        urls=[url_out(u, locale) for u in a.urls],
        recommendations=[s.Coded(code=c, text=x) for c, x in a.recommendations],
        limitations=[s.Coded(code=c, text=x) for c, x in a.limitations],
        model_version=a.model_version,
        analysed_text=a.analysed_text,
        thresholds=a.thresholds,
        model_weight=a.model_weight,
        created_at=scan.created_at,
    )


def scan_url(
    session: Session,
    url: str,
    locale: Locale,
    owner_id: uuid.UUID | None,
) -> s.AssessmentOut:
    u = analyze_url(url, make_lookup(session))
    score = max(u.score, 0.95) if u.threat_matches else u.score
    level = risk_level(score, DEFAULT_FUSION)
    category = "phishing" if level != "low" else "benign"
    recs = ["DONT_OPEN_LINK", "REPORT"] if level != "low" else ["STAY_ALERT"]
    if any(f.code == "EXECUTABLE_DOWNLOAD" for f in u.findings) and level != "low":
        category = "malicious_attachment"
        recs.insert(1, "DONT_INSTALL")
    limits = ["NO_ACTIVE_URL_CHECK", "NOT_IN_FEEDS_NOT_SAFE"]
    indicators = [
        s.IndicatorOut(
            code=f.code,
            source="threat_intel" if f.code == "THREAT_INTEL_MATCH" else "url",
            severity=f.severity,
            weight=f.weight,
            title=finding_text(f.code, f.args, locale),
            evidence=f.evidence,
        )
        for f in sorted(u.findings, key=lambda f: -f.weight)
    ]
    scan, receipt = _persist(
        session,
        kind="url",
        fingerprint_source=u.normalized or url,
        a_category=category,
        level=level,
        score=score,
        confidence=None,
        language="n/a",
        urls=[u],
        components={"url": score},
        indicators=[(i.code, i.source, i.severity, i.weight) for i in indicators],
        owner_id=owner_id,
        model=None,
    )
    return s.AssessmentOut(
        scan_id=scan.id,
        receipt=receipt,
        kind="url",
        category=category,
        risk_level=level,
        risk_score=score,
        model_confidence=None,
        category_scores={},
        components={"url": score},
        language=None,
        indicators=indicators,
        urls=[url_out(u, locale)],
        recommendations=[s.Coded(code=c, text=t(RECOMMENDATIONS, c, locale)) for c in recs],
        limitations=[s.Coded(code=c, text=t(LIMITATIONS, c, locale)) for c in limits],
        model_version=None,
        thresholds={
            "medium": DEFAULT_FUSION.medium,
            "high": DEFAULT_FUSION.high,
            "critical": DEFAULT_FUSION.critical,
        },
        created_at=scan.created_at,
    )


def _encode_cursor(created: datetime, scan_id: uuid.UUID) -> str:
    raw = f"{created.isoformat()}|{scan_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        ts, sid = raw.split("|", 1)
        return datetime.fromisoformat(ts), uuid.UUID(sid)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError("invalid cursor") from exc


def list_scans(
    session: Session,
    owner_id: uuid.UUID,
    limit: int,
    cursor: str | None,
    risk: str | None = None,
) -> s.Page[s.ScanSummary]:
    q = (
        select(Scan)
        .where(Scan.owner_id == owner_id)
        .options(selectinload(Scan.indicators))
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(limit + 1)
    )
    if risk:
        q = q.where(Scan.risk_level == risk)
    if cursor:
        ts, sid = _decode_cursor(cursor)
        q = q.where((Scan.created_at < ts) | ((Scan.created_at == ts) & (Scan.id < sid)))
    rows = list(session.execute(q).scalars())
    more = len(rows) > limit
    rows = rows[:limit]
    return s.Page[s.ScanSummary](
        items=[_summary(r) for r in rows],
        next_cursor=_encode_cursor(rows[-1].created_at, rows[-1].id) if more and rows else None,
    )


def _summary(r: Scan) -> s.ScanSummary:
    return s.ScanSummary(
        id=r.id,
        kind=r.kind,
        category=r.category,
        risk_level=r.risk_level,
        risk_score=r.risk_score,
        language=r.language,
        indicator_codes=sorted({i.code for i in r.indicators}),
        registrable_domains=r.registrable_domains,
        created_at=r.created_at,
        expires_at=r.expires_at,
    )


def get_scan(
    session: Session, scan_id: uuid.UUID, owner_id: uuid.UUID, is_admin: bool
) -> s.ScanSummary:
    r = session.get(Scan, scan_id, options=[selectinload(Scan.indicators)])
    # Same error for "missing" and "not yours" so IDs cannot be probed.
    if r is None or (r.owner_id != owner_id and not is_admin):
        raise NotFoundError
    return _summary(r)


def add_feedback(
    session: Session,
    scan_id: uuid.UUID,
    req: s.FeedbackRequest,
    owner_id: uuid.UUID | None,
) -> s.FeedbackOut:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise NotFoundError
    if owner_id is not None:
        if scan.owner_id != owner_id:
            raise NotFoundError
    else:
        if (
            not req.receipt
            or scan.receipt_digest is None
            or keyed_digest(req.receipt, "receipt") != scan.receipt_digest
        ):
            raise NotFoundError
    # One feedback per scan, enforced by the unique key. A concurrent duplicate
    # waits for the first insert, then inserts nothing and gets a 409.
    created_at = session.execute(
        pg_insert(Feedback)
        .values(
            scan_id=scan_id,
            verdict=req.verdict,
            suggested_category=req.suggested_category,
            note=req.note,
            created_at=datetime.now(UTC),
        )
        .on_conflict_do_nothing(constraint="uq_feedback_one_per_scan")
        .returning(Feedback.created_at)
    ).scalar_one_or_none()
    if created_at is None:
        raise ConflictError
    return s.FeedbackOut(scan_id=scan_id, verdict=req.verdict, created_at=created_at)


def purge_expired(session: Session, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(UTC)
    settings = get_settings()
    scans = rowcount(session.execute(delete(Scan).where(Scan.expires_at <= now)))
    audits = rowcount(
        session.execute(
            delete(AuditEvent).where(
                AuditEvent.created_at <= now - timedelta(days=settings.audit_retention_days)
            )
        )
    )
    logins = rowcount(session.execute(delete(WebLogin).where(WebLogin.expires_at <= now)))
    kept = content.purge(session, now)
    return {"scans": scans, "audit_events": audits, "web_logins": logins, "stored_messages": kept}


def rowcount(result: object) -> int:
    # DML results are CursorResult at runtime; the generic Result type hides rowcount.
    return int(getattr(result, "rowcount", 0) or 0)


def stats(session: Session, days: int, model: LoadedModel | None) -> s.StatsOut:
    since = datetime.now(UTC) - timedelta(days=days)
    base = select(Scan).where(Scan.created_at >= since).subquery()

    def grouped(col: str) -> dict[str, int]:
        c = getattr(base.c, col)
        return {
            str(k): int(v) for k, v in session.execute(select(c, func.count()).group_by(c)).all()
        }

    day = cast(base.c.created_at, Date)
    by_day_rows = session.execute(
        select(day, base.c.risk_level, func.count()).group_by(day, base.c.risk_level).order_by(day)
    ).all()
    by_day: dict[str, Counter[str]] = {}
    for d, lvl, n in by_day_rows:
        by_day.setdefault(d.isoformat(), Counter())[lvl] += int(n)
    top = session.execute(
        select(ScanIndicator.code, func.count())
        .join(Scan)
        .where(Scan.created_at >= since, ScanIndicator.weight > 0)
        .group_by(ScanIndicator.code)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    fb = {
        str(k): int(v)
        for k, v in session.execute(
            select(Feedback.verdict, func.count())
            .join(Scan)
            .where(Scan.created_at >= since)
            .group_by(Feedback.verdict)
        ).all()
    }
    total = int(session.execute(select(func.count()).select_from(base)).scalar_one())
    return s.StatsOut(
        window_days=days,
        total_scans=total,
        by_risk_level=grouped("risk_level"),
        by_category=grouped("category"),
        by_language=grouped("language"),
        by_day=[{"date": d, **dict(c)} for d, c in by_day.items()],
        top_indicators=[
            {"code": c, "count": int(n), "title": t(INDICATORS, c, "en")} for c, n in top
        ],
        feedback=fb,
        model_version=model.version if model else None,
    )


def audit(
    session: Session,
    action: str,
    actor_id: uuid.UUID | None,
    target: str | None,
    ip_pseudonym: str | None,
    **details: object,
) -> None:
    session.add(
        AuditEvent(
            action=action,
            actor_id=actor_id,
            target=target,
            ip_pseudonym=ip_pseudonym,
            details=details,
        )
    )
