"""Demo rows for a local workspace: scans of synthetic messages, spread over the last 30
days, and a few cases. Every row is marked is_demo, the workspace shows a banner while
any exist, and loading is refused in production."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from qazaqshield.api import schemas as s
from qazaqshield.config import get_settings
from qazaqshield.db.models import Case, Scan
from qazaqshield.engine.normalize import normalize
from qazaqshield.engine.pipeline import assess_message
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.ml.synthetic import generate
from qazaqshield.services import cases, content, scans

DEMO_SEED = 20261224


class ProductionError(Exception):
    pass


def clear(session: Session) -> dict[str, int]:
    # Case links and kept messages go with their rows (ON DELETE CASCADE).
    n_cases = scans.rowcount(session.execute(delete(Case).where(Case.is_demo.is_(True))))
    n_scans = scans.rowcount(session.execute(delete(Scan).where(Scan.is_demo.is_(True))))
    return {"scans": n_scans, "cases": n_cases}


def load(
    session: Session,
    model: LoadedModel | None,
    count: int = 240,
    now: datetime | None = None,
) -> dict[str, int]:
    if get_settings().env == "production":
        raise ProductionError("demo data is never loaded in production")
    now = now or datetime.now(UTC)
    rng = random.Random(DEMO_SEED)  # noqa: S311 - spreads demo timestamps, not a secret
    pool = generate(per_template=3, seed=DEMO_SEED)
    picked = rng.sample(pool, min(count, len(pool)))
    keep = content.storage_enabled()
    made: list[Scan] = []
    for n, ex in enumerate(picked):
        a = assess_message(ex.text, model=model, locale="en")
        # Older days get fewer scans, so the chart is not flat.
        at = now - timedelta(
            days=min(29, int(rng.expovariate(1 / 9))), minutes=rng.randint(0, 1439)
        )
        scan, _ = scans._persist(
            session,
            kind="message",
            fingerprint_source=normalize(ex.text).text,
            a_category=a.category,
            level=a.risk_level,
            score=a.risk_score,
            confidence=a.model_confidence,
            language=a.language.language,
            urls=a.urls,
            components={**a.components, "model_weight": a.model_weight or -1.0},
            indicators=scans.stored_indicators(a),
            owner_id=None,
            model=model,
            now=at,
            is_demo=True,
        )
        if keep and n % 20 == 0 and a.risk_level != "low":
            content.keep(session, scan.id, ex.text, scan.expires_at, now=at)
        made.append(scan)
    risky = sorted(
        (x for x in made if x.risk_level in ("high", "critical")), key=lambda x: x.created_at
    )
    titles = (
        "Kaspi code requests by phone",
        "Look-alike eGov links",
        "Fake grant fees",
        "Safe account transfers",
    )
    opened = 0
    for i, title in enumerate(titles):
        group = risky[i * 3 : i * 3 + 3]
        if not group:
            break
        case_id = cases.create(
            session, s.CaseCreate(title=title, scan_ids=[x.id for x in group]), None
        )
        if i % 2:
            cases.update(session, case_id, s.CaseUpdate(status="triaging"), None)
        opened += 1
    session.flush()
    total = session.execute(select(Scan.id).where(Scan.is_demo.is_(True))).all()
    return {"scans": len(total), "cases": opened}
