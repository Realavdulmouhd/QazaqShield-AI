"""ATT&CK mapping: every cited id is one that was checked, and lookups work."""

from __future__ import annotations

from pathlib import Path

import pytest

from qazaqshield.engine.attack import (
    RULE_TECHNIQUES,
    TECHNIQUES,
    URL_FINDINGS,
    technique_url,
    techniques_for,
)
from qazaqshield.urlintel import analyzer


def test_every_mapped_technique_was_checked() -> None:
    cited = {t for ts in (*RULE_TECHNIQUES.values(), *URL_FINDINGS.values()) for t in ts}
    assert cited <= TECHNIQUES.keys()
    assert "T1656" not in TECHNIQUES


def test_every_mapped_finding_is_one_the_analyzer_emits() -> None:
    source = Path(analyzer.__file__).read_text(encoding="utf-8")
    for code in set(URL_FINDINGS) - {"URL_RISK"}:
        assert f'"{code}"' in source, code


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("ASK_OTP_CODE", ("T1598",)),
        ("AUTHORITY_IMPERSONATION", ("T1684.001",)),
        ("HOMOGRAPH_OF_BRAND", ("T1583.001", "T1566.002", "T1204.001")),
        ("EXECUTABLE_DOWNLOAD", ("T1204.002", "T1566.002")),
        ("LONG_URL", ()),
        ("NOT_A_CODE", ()),
    ],
)
def test_techniques_for(code: str, expected: tuple[str, ...]) -> None:
    assert techniques_for(code) == expected


def test_technique_url_uses_the_subtechnique_path() -> None:
    assert technique_url("T1566.002") == "https://attack.mitre.org/techniques/T1566/002"
    assert technique_url("T1598") == "https://attack.mitre.org/techniques/T1598"


def test_attack_map_endpoint_lists_every_mapping(db: None) -> None:
    from fastapi.testclient import TestClient

    from qazaqshield.api.app import create_app
    from qazaqshield.services.ratelimit import MemoryRateLimiter

    with TestClient(create_app(model=None, limiter=MemoryRateLimiter())) as c:
        body = c.get("/v1/attack").json()
    assert body["attack_version"] == "20.2"
    assert {t["id"] for t in body["techniques"]} == set(TECHNIQUES)
    assert body["rules"]["ASK_OTP_CODE"] == ["T1598"]
    assert body["link_findings"]["TYPOSQUAT_OF_BRAND"][0] == "T1583.001"
