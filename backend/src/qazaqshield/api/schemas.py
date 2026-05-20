"""Public API contract (request/response models)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Locale = Literal["kk", "ru", "en"]
RiskLevel = Literal["low", "medium", "high", "critical"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class MessageScanRequest(Strict):
    text: str = Field(
        min_length=1,
        max_length=20_000,
        description="Message text. Not stored; only a keyed fingerprint is kept.",
    )
    locale: Locale = Field("en", description="Language for explanations, not for detection.")

    @field_validator("text")
    @classmethod
    def _no_nul(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("NUL characters are not allowed")
        return v


class UrlScanRequest(Strict):
    url: str = Field(min_length=3, max_length=2048)
    locale: Locale = "en"

    @field_validator("url")
    @classmethod
    def _single_token(cls, v: str) -> str:
        if any(c.isspace() for c in v) or "\x00" in v:
            raise ValueError("URL must be a single token without whitespace")
        return v


class LanguageOut(BaseModel):
    detected: Literal["kk", "ru", "en", "mixed", "unknown"]
    distribution: dict[str, float]
    evidence_share: float = Field(
        description="Share of evidence for the top language. "
        "Heuristic, not a calibrated probability."
    )
    is_mixed: bool


class IndicatorOut(BaseModel):
    code: str
    source: Literal["rule", "url", "normalization", "threat_intel", "model"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: float
    title: str
    evidence: str = Field("", description="Excerpt from your input. Returned, never stored.")
    span: tuple[int, int] | None = None
    attack_techniques: list[str] = []


class UrlFindingOut(BaseModel):
    code: str
    severity: str
    weight: float
    detail: str
    evidence: str


class UrlOut(BaseModel):
    input: str
    normalized: str | None
    host: str | None
    host_unicode: str | None
    registrable_domain: str | None
    score: float
    official_brand: str | None
    impersonated_brand: str | None
    findings: list[UrlFindingOut]
    threat_intel_matches: list[dict[str, str | None]]


class Coded(BaseModel):
    code: str
    text: str


class AssessmentOut(BaseModel):
    scan_id: uuid.UUID | None
    receipt: str | None = Field(
        None,
        description="One-time token that lets an anonymous caller send feedback for this scan.",
    )
    kind: Literal["message", "url"]
    category: str
    risk_level: RiskLevel
    risk_score: float = Field(
        ge=0,
        le=1,
        description="Fused risk score. Ranks risk; it is "
        "not the probability that this is an attack.",
    )
    model_confidence: float | None = Field(
        None,
        description="Calibrated probability the model assigns to its top category on "
        "data like its training data. Not a probability of fraud.",
    )
    category_scores: dict[str, float]
    components: dict[str, float]
    language: LanguageOut | None
    indicators: list[IndicatorOut]
    urls: list[UrlOut]
    recommendations: list[Coded]
    limitations: list[Coded]
    model_version: str | None
    thresholds: dict[str, float] = Field(
        default_factory=dict,
        description="Score at which medium, high and critical start for this result.",
    )
    model_weight: float | None = Field(
        None,
        description="Share of the text score taken from the model; the rest comes from "
        "tactic rules. Null when no model ran.",
    )
    analysed_text: str | None = Field(
        None,
        description="Your text after Unicode normalization (hidden characters removed). "
        "Indicator spans are code-point offsets into this string. Returned, never stored.",
    )
    created_at: datetime


class ScanSummary(BaseModel):
    id: uuid.UUID
    kind: str
    category: str
    risk_level: RiskLevel
    risk_score: float
    language: str
    indicator_codes: list[str]
    registrable_domains: list[str]
    created_at: datetime
    expires_at: datetime


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None


class FeedbackRequest(Strict):
    verdict: Literal["correct", "false_positive", "false_negative", "wrong_category"]
    suggested_category: str | None = Field(None, max_length=32)
    note: str | None = Field(
        None, max_length=500, description="Optional. Do not include personal data."
    )
    receipt: str | None = Field(None, max_length=64)


class FeedbackOut(BaseModel):
    scan_id: uuid.UUID
    verdict: str
    created_at: datetime


class ThreatIndicatorIn(Strict):
    kind: Literal["url", "domain", "ip"]
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.:-]+$")
    threat_type: str = Field("phishing", max_length=64)
    confidence: float = Field(0.5, ge=0, le=1)


class ThreatIndicatorOut(BaseModel):
    id: int
    kind: str
    value: str
    source: str
    threat_type: str
    confidence: float
    active: bool


class StatsOut(BaseModel):
    window_days: int
    total_scans: int
    by_risk_level: dict[str, int]
    by_category: dict[str, int]
    by_language: dict[str, int]
    by_day: list[dict[str, int | str]]
    top_indicators: list[dict[str, int | str]]
    feedback: dict[str, int]
    model_version: str | None


class ModelInfoOut(BaseModel):
    name: str
    version: str
    sha256: str
    system: str | None
    fusion: dict[str, float] | None = None
    data: dict[str, object]
    evaluation: dict[str, object]


class SignInRequest(Strict):
    api_key: str = Field(min_length=1, max_length=80, description="Format: qs_<prefix>_<secret>")


class AccountUser(BaseModel):
    id: uuid.UUID
    email: str
    role: Literal["admin", "analyst", "member"]


class SignInOut(BaseModel):
    token: str = Field(description="Bearer token. Shown once; only a keyed digest is stored.")
    expires_at: datetime
    user: AccountUser


class AccountOut(BaseModel):
    user: AccountUser
    expires_at: datetime | None = Field(
        None, description="End of the browser sign-in; null when the caller used an API key."
    )


class Problem(BaseModel):
    """RFC 9457 problem details."""

    type: str = "about:blank"
    title: str
    status: int
    detail: str | None = None
    instance: str | None = None
    request_id: str | None = None
    errors: list[dict[str, object]] | None = None
