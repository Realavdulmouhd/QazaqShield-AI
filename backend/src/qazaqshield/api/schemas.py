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
    keep_for_review: bool = Field(
        False,
        description="Keep the text, encrypted, for analysts working on a case. Off by "
        "default; deleted after the content retention period.",
    )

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


class AttackMapOut(BaseModel):
    attack_version: str
    techniques: list[dict[str, str]]
    rules: dict[str, list[str]]
    link_findings: dict[str, list[str]]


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


# Analyst workspace. Every figure comes from stored rows; nothing here carries
# message text except StoredMessageOut, which only a case can open.

CaseStatus = Literal["new", "triaging", "confirmed_fraud", "false_positive", "closed"]


class NumberedPage[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class WorkspaceScan(BaseModel):
    id: uuid.UUID
    kind: str
    category: str
    risk_level: RiskLevel
    risk_score: float
    language: str
    indicator_codes: list[str]
    registrable_domains: list[str]
    created_at: datetime
    is_demo: bool
    kept: bool = Field(description="The sender asked to keep the text for review.")
    case_ids: list[uuid.UUID]


class TechniqueOut(BaseModel):
    id: str
    name: str
    url: str


class EvidenceOut(BaseModel):
    code: str
    source: str
    severity: str
    weight: float
    title: str
    techniques: list[TechniqueOut]


class TimelineEntry(BaseModel):
    at: datetime
    kind: str
    detail: dict[str, object] = {}


class ScanDetail(BaseModel):
    scan: WorkspaceScan
    expires_at: datetime
    rules: list[EvidenceOut]
    link_findings: list[EvidenceOut]
    obfuscation: list[EvidenceOut]
    model_signals: list[EvidenceOut]
    other: list[EvidenceOut]
    components: dict[str, float]
    model_weight: float | None
    model_version: str | None
    thresholds: dict[str, float] | None
    techniques: list[TechniqueOut]
    feedback: str | None
    kept_until: datetime | None
    timeline: list[TimelineEntry]


class Count(BaseModel):
    key: str
    count: int
    label: str | None = Field(None, description="Name of a rule or link finding, localised.")


class OverviewOut(BaseModel):
    window_days: int
    total_scans: int
    scans_per_day: list[dict[str, int | str]]
    risk_levels: list[Count]
    languages: list[Count]
    top_rules: list[Count]
    top_link_findings: list[Count]
    open_cases: list[Count]
    model_version: str | None
    model_trained: str | None = Field(
        None, description="Date in the model version string; evaluation.json has no timestamp."
    )
    demo_scans: int


class StatusOut(BaseModel):
    demo_scans: int
    demo_cases: int
    storage_enabled: bool


class IndicatorRow(BaseModel):
    kind: Literal["domain", "url", "ip"]
    value: str
    origin: Literal["scans", "threat_intel"]
    first_seen: datetime
    last_seen: datetime
    count: int
    max_risk: RiskLevel | None
    findings: list[str]
    sources: list[str]


class CampaignOut(BaseModel):
    key: str
    basis: Literal["shared_domain", "same_rules"]
    scans: int
    first_seen: datetime
    last_seen: datetime
    risk_levels: dict[str, int]
    languages: dict[str, int]
    scan_ids: list[uuid.UUID]


class SearchHit(BaseModel):
    kind: Literal["scan", "case", "domain", "user"]
    id: str
    label: str


class CaseCreate(Strict):
    title: str = Field(min_length=1, max_length=200)
    scan_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)
    severity: RiskLevel | None = Field(
        None, description="Defaults to the highest risk level among the scans."
    )


class CaseUpdate(Strict):
    status: CaseStatus | None = None
    severity: RiskLevel | None = None
    assignee_id: uuid.UUID | None = None
    unassign: bool = False


class CaseNote(Strict):
    body: str = Field(
        min_length=1,
        max_length=4000,
        description="The analyst's own words. Do not paste message text or personal data.",
    )


class CaseScansAdd(Strict):
    scan_ids: list[uuid.UUID] = Field(min_length=1, max_length=50)


class CaseEventOut(BaseModel):
    id: int
    kind: str
    actor: str | None
    body: str | None
    details: dict[str, object]
    created_at: datetime


class CaseSummary(BaseModel):
    id: uuid.UUID
    title: str
    status: CaseStatus
    severity: RiskLevel
    assignee: str | None
    scan_count: int
    created_at: datetime
    updated_at: datetime
    is_demo: bool


class CaseOut(CaseSummary):
    scans: list[WorkspaceScan]
    events: list[CaseEventOut]


class StoredMessageOut(BaseModel):
    scan_id: uuid.UUID
    text: str = Field(description="The text as the sender submitted it.")
    analysed_text: str = Field(
        description="The text after Unicode normalization; indicator spans point here."
    )
    kept_until: datetime
    indicators: list[IndicatorOut] = Field(
        description="The rules run again on the kept text, so the matched phrases can be "
        "shown. Not stored."
    )


class AuditOut(BaseModel):
    id: int
    action: str
    actor: str | None
    target: str | None
    details: dict[str, object]
    created_at: datetime


class HealthOut(BaseModel):
    database: str
    redis: str
    model: dict[str, object]
    migration: str | None
    storage: dict[str, object]
    retention: dict[str, int]
    rows: dict[str, int]


class KeyOut(BaseModel):
    id: uuid.UUID
    prefix: str
    label: str
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None


class KeyCreate(Strict):
    label: str = Field(min_length=1, max_length=100)
    current_key: str | None = Field(
        default=None,
        max_length=200,
        description="One of your current API keys. Required when signed in through the browser.",
    )


class KeyCreated(KeyOut):
    token: str = Field(description="Shown once; only a keyed digest is stored.")


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    role: Literal["admin", "analyst", "member"]
    is_active: bool
    created_at: datetime
    active_keys: int


class UserUpdate(Strict):
    role: Literal["admin", "analyst", "member"] | None = None
    is_active: bool | None = None
