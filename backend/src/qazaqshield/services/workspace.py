"""Read side of the analyst workspace: the scan table, one scan's evidence, the overview,
indicators with their STIX export, heuristic campaigns, the ATT&CK layer and search.

Everything here is computed from stored rows. Scans keep no message text and no full
URL, so indicators from scans are registrable domains only.
"""

from __future__ import annotations

import json
import re
import uuid
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from sqlalchemy import Date, cast, func, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session, selectinload

from qazaqshield.api import schemas as s
from qazaqshield.db.models import (
    AuditEvent,
    Case,
    CaseScan,
    Feedback,
    ModelVersion,
    Scan,
    ScanIndicator,
    StoredMessage,
    ThreatIndicator,
)
from qazaqshield.engine.attack import ATTACK_VERSION, TECHNIQUES, technique_url, techniques_for
from qazaqshield.engine.i18n import FINDINGS, INDICATORS, Locale, finding_text, t
from qazaqshield.ml.registry import LoadedModel

RISK_ORDER = ("low", "medium", "high", "critical")
_VERSION_DATE = re.compile(r"^(\d{4})(\d{2})(\d{2})-")


class NotFoundError(Exception):
    pass


class _Blank(dict[str, str]):
    def __missing__(self, key: str) -> str:
        return "…"


def title(code: str, locale: Locale) -> str:
    """A stored indicator has no arguments (the brand a link imitates is not kept), so
    finding templates are filled with an ellipsis."""
    if code in INDICATORS:
        return t(INDICATORS, code, locale)
    if code in FINDINGS:
        return t(FINDINGS, code, locale).format_map(_Blank())
    return code


def technique_list(ids: set[str] | tuple[str, ...]) -> list[s.TechniqueOut]:
    return [
        s.TechniqueOut(id=x, name=TECHNIQUES.get(x, x), url=technique_url(x)) for x in sorted(ids)
    ]


@dataclass(frozen=True, slots=True)
class ScanFilter:
    risk: tuple[str, ...] = ()
    kind: str | None = None
    language: str | None = None
    category: str | None = None
    code: str | None = None
    domain: str | None = None
    demo: bool | None = None
    kept: bool | None = None
    since: datetime | None = None
    until: datetime | None = None


SORTS = {"created_at": Scan.created_at, "risk_score": Scan.risk_score}


def _filtered(f: ScanFilter) -> Any:
    q = select(Scan)
    if f.risk:
        q = q.where(Scan.risk_level.in_(f.risk))
    if f.kind:
        q = q.where(Scan.kind == f.kind)
    if f.language:
        q = q.where(Scan.language == f.language)
    if f.category:
        q = q.where(Scan.category == f.category)
    if f.code:
        q = q.where(Scan.id.in_(select(ScanIndicator.scan_id).where(ScanIndicator.code == f.code)))
    if f.domain:
        q = q.where(cast(Scan.registrable_domains, JSONB).contains([f.domain]))
    if f.demo is not None:
        q = q.where(Scan.is_demo.is_(f.demo))
    if f.kept is not None:
        kept = Scan.id.in_(select(StoredMessage.scan_id))
        q = q.where(kept if f.kept else ~kept)
    if f.since:
        q = q.where(Scan.created_at >= f.since)
    if f.until:
        q = q.where(Scan.created_at < f.until)
    return q


def _rows(session: Session, scans: list[Scan]) -> list[s.WorkspaceScan]:
    ids = [x.id for x in scans]
    kept = set(
        session.execute(
            select(StoredMessage.scan_id).where(StoredMessage.scan_id.in_(ids))
        ).scalars()
    )
    cases: dict[uuid.UUID, list[uuid.UUID]] = defaultdict(list)
    for case_id, scan_id in session.execute(
        select(CaseScan.case_id, CaseScan.scan_id).where(CaseScan.scan_id.in_(ids))
    ):
        cases[scan_id].append(case_id)
    return [
        s.WorkspaceScan(
            id=x.id,
            kind=x.kind,
            category=x.category,
            risk_level=x.risk_level,
            risk_score=x.risk_score,
            language=x.language,
            indicator_codes=sorted({i.code for i in x.indicators}),
            registrable_domains=x.registrable_domains,
            created_at=x.created_at,
            is_demo=x.is_demo,
            kept=x.id in kept,
            case_ids=sorted(cases[x.id]),
        )
        for x in scans
    ]


def list_scans(
    session: Session,
    f: ScanFilter,
    sort: str,
    order: Literal["asc", "desc"],
    page: int,
    page_size: int,
) -> s.NumberedPage[s.WorkspaceScan]:
    base = _filtered(f)
    total = int(session.execute(select(func.count()).select_from(base.subquery())).scalar_one())
    col = SORTS[sort]
    # The id breaks ties, so a page never repeats or skips a row between requests.
    ordering = (col.asc(), Scan.id.asc()) if order == "asc" else (col.desc(), Scan.id.desc())
    rows = list(
        session.execute(
            base.options(selectinload(Scan.indicators))
            .order_by(*ordering)
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).scalars()
    )
    return s.NumberedPage[s.WorkspaceScan](
        items=_rows(session, rows), total=total, page=page, page_size=page_size
    )


def _evidence(ind: ScanIndicator, locale: Locale) -> s.EvidenceOut:
    return s.EvidenceOut(
        code=ind.code,
        source=ind.source,
        severity=ind.severity,
        weight=ind.weight,
        title=title(ind.code, locale),
        techniques=technique_list(techniques_for(ind.code)),
    )


def scan_detail(session: Session, scan_id: uuid.UUID, locale: Locale) -> s.ScanDetail:
    scan = session.get(Scan, scan_id, options=[selectinload(Scan.indicators)])
    if scan is None:
        raise NotFoundError
    row = _rows(session, [scan])[0]
    inds = sorted(scan.indicators, key=lambda i: -i.weight)
    groups: dict[str, list[s.EvidenceOut]] = defaultdict(list)
    for i in inds:
        key = {"rule": "rules", "url": "links", "threat_intel": "links"}.get(i.source, i.source)
        groups[key].append(_evidence(i, locale))
    version = session.get(ModelVersion, scan.model_version_id) if scan.model_version_id else None
    weight = scan.components.get("model_weight")
    stored = session.execute(
        select(StoredMessage).where(StoredMessage.scan_id == scan_id)
    ).scalar_one_or_none()
    fb = session.execute(select(Feedback).where(Feedback.scan_id == scan_id)).scalar_one_or_none()

    timeline = [
        s.TimelineEntry(at=scan.created_at, kind="scanned", detail={"risk": scan.risk_level})
    ]
    if stored is not None:
        timeline.append(s.TimelineEntry(at=stored.created_at, kind="kept"))
    if fb is not None:
        timeline.append(
            s.TimelineEntry(at=fb.created_at, kind="feedback", detail={"verdict": fb.verdict})
        )
    for case_id, added in session.execute(
        select(CaseScan.case_id, CaseScan.added_at).where(CaseScan.scan_id == scan_id)
    ):
        timeline.append(
            s.TimelineEntry(at=added, kind="added_to_case", detail={"case_id": str(case_id)})
        )
    for at in session.execute(
        select(AuditEvent.created_at).where(
            AuditEvent.action == "stored_message.view", AuditEvent.target == str(scan_id)
        )
    ).scalars():
        timeline.append(s.TimelineEntry(at=at, kind="message_viewed"))
    timeline.sort(key=lambda e: e.at)

    return s.ScanDetail(
        scan=row,
        expires_at=scan.expires_at,
        rules=groups["rules"],
        link_findings=groups["links"],
        obfuscation=groups["normalization"],
        # The classifier's own signal is a prediction, so it is kept out of the evidence.
        model_signals=groups["model"],
        other=[
            e
            for k, v in groups.items()
            if k not in ("rules", "links", "normalization", "model")
            for e in v
        ],
        components={k: v for k, v in scan.components.items() if k != "model_weight"},
        model_weight=weight if weight is not None and weight >= 0 else None,
        model_version=version.version if version else None,
        thresholds=None,
        techniques=technique_list({x for i in inds for x in techniques_for(i.code)}),
        feedback=fb.verdict if fb else None,
        kept_until=stored.expires_at if stored else None,
        timeline=timeline,
    )


def _day(d: date) -> str:
    return d.isoformat()


# A count covers findings about many brands and sources, so the name leaves them out.
_ANY_ARG = (("brand", "…"), ("source", "…"))


def _link_name(code: str, locale: Locale) -> str:
    # URL_RISK, the score that sums up a link, is an indicator, not a link finding.
    if code in FINDINGS:
        return finding_text(code, _ANY_ARG, locale)
    return t(INDICATORS, code, locale)


def overview(
    session: Session, model: LoadedModel | None, days: int = 30, locale: Locale = "en"
) -> s.OverviewOut:
    today = datetime.now(UTC).date()
    start = today - timedelta(days=days - 1)
    since = datetime.combine(start, datetime.min.time(), tzinfo=UTC)
    in_window = Scan.created_at >= since
    day = cast(Scan.created_at, Date)
    per_day: dict[str, Counter[str]] = {_day(start + timedelta(n)): Counter() for n in range(days)}
    for d, lvl, n in session.execute(
        select(day, Scan.risk_level, func.count()).where(in_window).group_by(day, Scan.risk_level)
    ):
        if _day(d) in per_day:
            per_day[_day(d)][lvl] += int(n)

    def counts(stmt: Any) -> list[s.Count]:
        return [s.Count(key=str(k), count=int(v)) for k, v in session.execute(stmt)]

    def by(col: Any) -> list[s.Count]:
        return counts(
            select(col, func.count()).where(in_window).group_by(col).order_by(func.count().desc())
        )

    def top(source: tuple[str, ...], name: Callable[[str], str]) -> list[s.Count]:
        rows = counts(
            select(ScanIndicator.code, func.count())
            .join(Scan)
            .where(in_window, ScanIndicator.source.in_(source), ScanIndicator.weight > 0)
            .group_by(ScanIndicator.code)
            .order_by(func.count().desc(), ScanIndicator.code)
            .limit(8)
        )
        return [r.model_copy(update={"label": name(r.key)}) for r in rows]

    version = model.version if model else None
    m = _VERSION_DATE.match(version or "")
    return s.OverviewOut(
        window_days=days,
        total_scans=sum(sum(c.values()) for c in per_day.values()),
        scans_per_day=[
            {"date": d, **{lvl: c[lvl] for lvl in RISK_ORDER}} for d, c in per_day.items()
        ],
        risk_levels=by(Scan.risk_level),
        languages=by(Scan.language),
        top_rules=top(("rule",), lambda code: t(INDICATORS, code, locale)),
        top_link_findings=top(("url", "threat_intel"), lambda code: _link_name(code, locale)),
        open_cases=counts(
            select(Case.status, func.count())
            .where(Case.status != "closed")
            .group_by(Case.status)
            .order_by(Case.status)
        ),
        model_version=version,
        model_trained=f"{m[1]}-{m[2]}-{m[3]}" if m else None,
        demo_scans=demo_counts(session)[0],
    )


def demo_counts(session: Session) -> tuple[int, int]:
    scans = session.execute(select(func.count()).where(Scan.is_demo.is_(True))).scalar_one()
    cases = session.execute(select(func.count()).where(Case.is_demo.is_(True))).scalar_one()
    return int(scans), int(cases)


_DOMAIN_ROWS = text(
    """
    WITH d AS (
        SELECT s.id, s.created_at, s.risk_level,
               jsonb_array_elements_text(s.registrable_domains::jsonb) AS domain
        FROM scans s
        WHERE s.created_at >= :since
          AND (CAST(:demo AS boolean) IS NULL OR s.is_demo = CAST(:demo AS boolean))
    )
    SELECT d.domain, min(d.created_at), max(d.created_at), count(DISTINCT d.id), max(d.risk_level),
           coalesce(array_agg(DISTINCT i.code) FILTER (WHERE i.code IS NOT NULL), '{}')
    FROM d
    LEFT JOIN scan_indicators i
      ON i.scan_id = d.id AND i.source IN ('url', 'threat_intel') AND i.weight > 0
    WHERE (CAST(:domain AS text) IS NULL OR d.domain = CAST(:domain AS text))
    GROUP BY d.domain
    HAVING (CAST(:min_risk AS text) IS NULL OR max(d.risk_level) >= CAST(:min_risk AS risk_level))
    ORDER BY count(DISTINCT d.id) DESC, d.domain
    LIMIT :limit
    """
)


def indicators(
    session: Session,
    *,
    days: int = 30,
    domain: str | None = None,
    min_risk: str | None = None,
    demo: bool | None = None,
    include_feeds: bool = True,
    limit: int = 500,
) -> list[s.IndicatorRow]:
    since = datetime.now(UTC) - timedelta(days=days)
    out = [
        s.IndicatorRow(
            kind="domain",
            value=d,
            origin="scans",
            first_seen=first,
            last_seen=last,
            count=int(n),
            max_risk=risk,
            findings=sorted(codes),
            sources=["scans"],
        )
        for d, first, last, n, risk, codes in session.execute(
            _DOMAIN_ROWS,
            {
                "since": since,
                "domain": domain,
                "min_risk": min_risk,
                "demo": demo,
                "limit": limit,
            },
        )
    ]
    if include_feeds and min_risk is None:
        q = select(ThreatIndicator).where(ThreatIndicator.active.is_(True))
        if domain:
            q = q.where(ThreatIndicator.value.contains(domain, autoescape=True))
        for row in session.execute(
            q.order_by(ThreatIndicator.last_seen.desc()).limit(limit)
        ).scalars():
            out.append(
                s.IndicatorRow(
                    kind=row.kind,
                    value=row.value,
                    origin="threat_intel",
                    first_seen=row.first_seen,
                    last_seen=row.last_seen,
                    count=0,
                    max_risk=None,
                    findings=[row.threat_type],
                    sources=[row.source],
                )
            )
    return out


# Fixed so that the same domain always exports with the same STIX id.
_STIX_NAMESPACE = uuid.UUID("6f0d7d0c-8b9f-4a5e-9a51-3c2b9d0e7a14")
PRODUCER_ID = f"identity--{uuid.uuid5(_STIX_NAMESPACE, 'qazaqshield')}"


def _ts(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def _pattern(kind: str, value: str) -> str:
    # STIX patterning string literals escape backslash and single quote.
    literal = value.replace("\\", "\\\\").replace("'", "\\'")
    obj = {
        "domain": "domain-name",
        "url": "url",
        "ip": "ipv4-addr" if ":" not in value else "ipv6-addr",
    }[kind]
    return f"[{obj}:value = '{literal}']"


def stix_bundle(rows: list[s.IndicatorRow], now: datetime | None = None) -> dict[str, Any]:
    """A STIX 2.1 bundle: the producer identity and one indicator per row. Indicators
    are observations from this deployment's scans or its imported feeds; QazaqShield
    pulls no outside feed."""
    now = now or datetime.now(UTC)
    created = _ts(now)
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": PRODUCER_ID,
            "created": "2026-12-23T00:00:00.000Z",
            "modified": "2026-12-23T00:00:00.000Z",
            "name": "QazaqShield",
            "identity_class": "system",
        }
    ]
    for r in rows:
        severe = r.max_risk in ("high", "critical") or r.origin == "threat_intel"
        indicator: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(_STIX_NAMESPACE, f'{r.kind}:{r.value}')}",
            "created_by_ref": PRODUCER_ID,
            "created": created,
            "modified": created,
            "name": f"{r.kind} {r.value}",
            "description": (
                f"Seen in {r.count} QazaqShield scans; highest risk {r.max_risk}."
                if r.origin == "scans"
                else f"From the imported feed {', '.join(r.sources)}."
            ),
            "indicator_types": ["malicious-activity" if severe else "anomalous-activity"],
            "pattern": _pattern(r.kind, r.value),
            "pattern_type": "stix",
            "valid_from": _ts(r.first_seen),
            "labels": sorted(r.findings),
        }
        if not indicator["labels"]:
            del indicator["labels"]
        objects.append(indicator)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def campaigns(
    session: Session, *, days: int = 30, window_hours: int = 72, demo: bool | None = None
) -> list[s.CampaignOut]:
    """Heuristic groups: scans at medium risk or above that share a registrable domain,
    or that matched the same set of two or more tactic rules, with no more than
    `window_hours` between one scan and the next. A group says the messages look alike;
    it says nothing about who sent them."""
    since = datetime.now(UTC) - timedelta(days=days)
    q = (
        select(Scan)
        .where(Scan.created_at >= since, Scan.risk_level != "low")
        .options(selectinload(Scan.indicators))
        .order_by(Scan.created_at)
        .limit(5000)
    )
    if demo is not None:
        q = q.where(Scan.is_demo.is_(demo))
    keyed: dict[tuple[str, str], list[Scan]] = defaultdict(list)
    for scan in session.execute(q).scalars():
        for d in scan.registrable_domains:
            keyed[("shared_domain", d)].append(scan)
        rules = sorted({i.code for i in scan.indicators if i.source == "rule" and i.weight > 0})
        if len(rules) >= 2:
            keyed[("same_rules", "+".join(rules))].append(scan)
    gap = timedelta(hours=window_hours)
    out: list[s.CampaignOut] = []
    for (basis, key), scans in keyed.items():
        run: list[Scan] = []
        for item in [*scans, None]:
            if item is not None and (not run or item.created_at - run[-1].created_at <= gap):
                run.append(item)
                continue
            if len(run) >= 2:
                out.append(
                    s.CampaignOut(
                        key=key,
                        basis=basis,
                        scans=len(run),
                        first_seen=run[0].created_at,
                        last_seen=run[-1].created_at,
                        risk_levels=dict(Counter(x.risk_level for x in run)),
                        languages=dict(Counter(x.language for x in run)),
                        scan_ids=[x.id for x in run[:50]],
                    )
                )
            run = [item] if item is not None else []
    out.sort(key=lambda c: (-c.scans, c.key))
    return out


def navigator_layer(session: Session, days: int = 30) -> dict[str, Any]:
    """An ATT&CK Navigator layer (format 4.5) scoring each technique by the number of
    scans whose rules or link findings map to it."""
    since = datetime.now(UTC) - timedelta(days=days)
    per: Counter[str] = Counter()
    for _scan_id, codes in session.execute(
        select(ScanIndicator.scan_id, func.array_agg(ScanIndicator.code))
        .join(Scan)
        .where(Scan.created_at >= since, ScanIndicator.weight > 0)
        .group_by(ScanIndicator.scan_id)
    ):
        per.update({x for c in codes for x in techniques_for(c)})
    top = max(per.values(), default=0)
    return {
        "name": f"QazaqShield scans, last {days} days",
        "versions": {"attack": ATTACK_VERSION.split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Score: number of scans whose rules or link findings map to the "
        "technique. Mapping in docs/ATTACK.md.",
        "techniques": [
            {"techniqueID": k, "score": v, "comment": TECHNIQUES.get(k, ""), "enabled": True}
            for k, v in sorted(per.items())
        ],
        "gradient": {"colors": ["#eef2f6", "#3a6fb8"], "minValue": 0, "maxValue": max(top, 1)},
        "hideDisabled": False,
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


_DOMAIN_SEARCH = text(
    """
    SELECT DISTINCT d FROM scans, jsonb_array_elements_text(scans.registrable_domains::jsonb) AS d
    WHERE d LIKE :prefix ESCAPE '\\'
    ORDER BY d
    LIMIT 10
    """
)


def _like_prefix(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


_DOMAIN_LIKE = re.compile(r"^[a-z0-9.-]+\.[a-z0-9-]{2,}$|^xn--", re.IGNORECASE)


def search(session: Session, q: str) -> list[s.SearchHit]:
    """Exact scan or case id, or a registrable domain (exact or by prefix)."""
    q = q.strip()
    hits: list[s.SearchHit] = []
    try:
        ident = uuid.UUID(q)
    except ValueError:
        ident = None
    if ident is not None:
        if session.get(Scan, ident) is not None:
            hits.append(s.SearchHit(kind="scan", id=str(ident), label=str(ident)))
        case = session.get(Case, ident)
        if case is not None:
            hits.append(s.SearchHit(kind="case", id=str(ident), label=case.title))
        return hits
    if not _DOMAIN_LIKE.match(q) and len(q) < 3:
        return hits
    needle = q.lower().removeprefix("www.")
    domains = session.execute(_DOMAIN_SEARCH, {"prefix": _like_prefix(needle)}).scalars()
    hits.extend(s.SearchHit(kind="domain", id=d, label=d) for d in sorted(domains))
    return hits


def to_json(value: dict[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2) + "\n"
