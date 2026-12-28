"""Local threat-intelligence store: lookup and import.

Feeds (URLhaus, PhishTank, OpenPhish, CERT notices) are imported offline by an
operator, each under its own terms of use, into ``threat_indicators``. The scan
path only reads the local table: no third-party call happens while a user waits,
and no user content is sent to a third party.
"""

from __future__ import annotations

import csv
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from qazaqshield.db.models import INDICATOR_KINDS, ThreatIndicator
from qazaqshield.urlintel.analyzer import ThreatMatch, analyze_url


def normalize_indicator(kind: str, value: str) -> str:
    value = value.strip()
    if kind == "url":
        return analyze_url(value).normalized or value.lower()
    if kind == "domain":
        a = analyze_url(value)
        return a.host or value.lower().rstrip(".")
    return value.lower()


def make_lookup(session: Session):  # type: ignore[no-untyped-def]
    def lookup(keys: Iterable[tuple[str, str]]) -> list[ThreatMatch]:
        keys = list(keys)
        if not keys:
            return []
        rows = session.execute(
            select(ThreatIndicator).where(
                ThreatIndicator.active.is_(True),
                tuple_(ThreatIndicator.kind, ThreatIndicator.value).in_(keys),
            )
        ).scalars()
        return [
            ThreatMatch(r.source, r.value, r.threat_type, r.first_seen.date().isoformat())
            for r in rows
        ]

    return lookup


def import_csv(session: Session, path: Path, source: str) -> int:
    """CSV columns: kind,value[,threat_type][,confidence]. Returns rows upserted."""
    now = datetime.now(UTC)
    count = 0
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            kind = (row.get("kind") or "").strip()
            if kind not in INDICATOR_KINDS or not row.get("value"):
                continue
            stmt = (
                insert(ThreatIndicator)
                .values(
                    kind=kind,
                    value=normalize_indicator(kind, row["value"])[:2048],
                    source=source[:64],
                    threat_type=(row.get("threat_type") or "phishing")[:64],
                    confidence=float(row.get("confidence") or 0.5),
                    first_seen=now,
                    last_seen=now,
                    active=True,
                )
                .on_conflict_do_update(
                    constraint="uq_threat_kind_value_source",
                    set_={"last_seen": now, "active": True},
                )
            )
            session.execute(stmt)
            count += 1
    return count
