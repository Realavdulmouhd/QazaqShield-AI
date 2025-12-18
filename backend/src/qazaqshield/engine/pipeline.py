"""Assessment pipeline: one function from raw text to an explainable result.

Score fusion (all inputs in [0, 1]):

    tactic   = 1 - prod(1 - w_i)        over non-protective rule hits
    p_mal    = 1 - P_model(benign)      calibrated classifier, if loaded
    text     = a * p_mal + (1 - a) * tactic     (tactic alone if no model)
    url      = max URL score            from the static URL analyzer
    obf      = 0.3 mixed script / zero-width / spaced letters, 0.4 bidi controls,
               0.2 styled characters, else 0
    risk     = 1 - (1 - text)(1 - url)(1 - obf)
    risk     = max(risk, 0.95)          if any threat-intelligence match

Levels: low < medium <= high <= critical, split at three thresholds.

With a trained model, ``a`` and the thresholds come from the model manifest,
where training chose them on inner folds of the training data (see
qazaqshield.ml.train). Without a model, the hand-set defaults in
``DEFAULT_FUSION`` apply.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from qazaqshield.engine.i18n import INDICATORS, LIMITATIONS, RECOMMENDATIONS, Locale, t
from qazaqshield.engine.langid import LanguageResult, identify
from qazaqshield.engine.normalize import normalize
from qazaqshield.engine.rules import RuleHit, match_rules
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.urlintel.analyzer import (
    ThreatLookup,
    UrlAnalysis,
    analyze_url,
    combine_weights,
)
from qazaqshield.urlintel.extract import extract_urls, refang

RiskLevel = Literal["low", "medium", "high", "critical"]
Category = Literal[
    "benign",
    "phishing",
    "credential_harvesting",
    "financial_fraud",
    "impersonation",
    "fake_job",
    "fake_scholarship",
    "malicious_attachment",
    "social_engineering",
    "unknown",
]
MAX_TEXT_CHARS = 20_000


@dataclass(frozen=True, slots=True)
class Indicator:
    code: str
    source: Literal["rule", "url", "normalization", "threat_intel", "model"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    weight: float
    title: str
    evidence: str = ""
    span: tuple[int, int] | None = None
    attack: tuple[str, ...] = ()


@dataclass(slots=True)
class Assessment:
    category: Category
    risk_level: RiskLevel
    risk_score: float
    model_confidence: float | None
    category_scores: dict[str, float]
    language: LanguageResult
    indicators: list[Indicator]
    urls: list[UrlAnalysis]
    recommendations: list[tuple[str, str]]
    limitations: list[tuple[str, str]]
    components: dict[str, float]
    model_version: str | None
    normalized_length: int
    analysed_text: str
    signals: dict[str, int] = field(default_factory=dict)
    thresholds: dict[str, float] = field(default_factory=dict)
    model_weight: float | None = None


@dataclass(frozen=True, slots=True)
class FusionParams:
    model_weight: float = 0.6
    medium: float = 0.25
    high: float = 0.5
    critical: float = 0.8

    @classmethod
    def from_manifest(cls, manifest: dict[str, Any]) -> FusionParams:
        raw = manifest.get("fusion")
        if not isinstance(raw, dict):
            return DEFAULT_FUSION
        p = cls(
            float(raw["model_weight"]),
            float(raw["medium"]),
            float(raw["high"]),
            float(raw["critical"]),
        )
        if not (0 <= p.model_weight <= 1 and 0 < p.medium < p.high < p.critical <= 1):
            raise ValueError(f"invalid fusion parameters in manifest: {raw}")
        return p


DEFAULT_FUSION = FusionParams()


def fuse(
    p_mal: float | None,
    tactic: float,
    url: float,
    obf: float,
    intel_hit: bool,
    params: FusionParams = DEFAULT_FUSION,
) -> float:
    """The one place the risk score is computed; training evaluates this same function."""
    if p_mal is None:
        text_risk = tactic
    else:
        text_risk = params.model_weight * p_mal + (1 - params.model_weight) * tactic
    risk = combine_weights([text_risk, url, obf])
    if intel_hit:
        risk = max(risk, 0.95)
    return risk


def risk_level(score: float, params: FusionParams = DEFAULT_FUSION) -> RiskLevel:
    if score >= params.critical:
        return "critical"
    if score >= params.high:
        return "high"
    if score >= params.medium:
        return "medium"
    return "low"


def _severity(w: float) -> Literal["info", "low", "medium", "high", "critical"]:
    if w >= 0.8:
        return "critical"
    if w >= 0.5:
        return "high"
    if w >= 0.3:
        return "medium"
    if w > 0:
        return "low"
    return "info"


def assess_message(
    raw: str,
    *,
    model: LoadedModel | None,
    threat_lookup: ThreatLookup | None = None,
    locale: Locale = "en",
) -> Assessment:
    raw = raw[:MAX_TEXT_CHARS]
    norm = normalize(refang(raw))
    lang = identify(norm.text)
    hits = match_rules(norm.text)
    tactic_hits = [h for h in hits if h.category != "protective"]
    indicators: list[Indicator] = [_rule_indicator(h, locale) for h in hits]

    # Obfuscation.
    s = norm.signals
    obf = 0.0
    if s.bidi_controls:
        obf = max(obf, 0.4)
        indicators.append(
            Indicator(
                "OBFUSCATION_BIDI",
                "normalization",
                "high",
                0.4,
                t(INDICATORS, "OBFUSCATION_BIDI", locale),
                f"{s.bidi_controls} control characters",
            )
        )
    if s.zero_width_chars:
        obf = max(obf, 0.3)
        indicators.append(
            Indicator(
                "OBFUSCATION_ZERO_WIDTH",
                "normalization",
                "medium",
                0.3,
                t(INDICATORS, "OBFUSCATION_ZERO_WIDTH", locale),
                f"{s.zero_width_chars} characters",
            )
        )
    if s.mixed_script_words:
        obf = max(obf, 0.3)
        indicators.append(
            Indicator(
                "OBFUSCATION_MIXED_SCRIPT",
                "normalization",
                "medium",
                0.3,
                t(INDICATORS, "OBFUSCATION_MIXED_SCRIPT", locale),
                ", ".join(s.mixed_script_words[:5]),
            )
        )
    if s.spaced_letter_runs:
        obf = max(obf, 0.3)
        indicators.append(
            Indicator(
                "OBFUSCATION_SPACED_LETTERS",
                "normalization",
                "medium",
                0.3,
                t(INDICATORS, "OBFUSCATION_SPACED_LETTERS", locale),
                f"{s.spaced_letter_runs} runs",
            )
        )
    if s.fullwidth_or_compat_chars >= 3:
        obf = max(obf, 0.2)
        indicators.append(
            Indicator(
                "OBFUSCATION_COMPAT",
                "normalization",
                "low",
                0.2,
                t(INDICATORS, "OBFUSCATION_COMPAT", locale),
                f"{s.fullwidth_or_compat_chars} characters",
            )
        )

    # URLs.
    urls = [analyze_url(u, threat_lookup) for u in extract_urls(norm.text)]
    url_score = max((u.score for u in urls), default=0.0)
    intel_hit = any(u.threat_matches for u in urls)
    for u in urls:
        if u.threat_matches:
            indicators.append(
                Indicator(
                    "THREAT_INTEL_MATCH",
                    "threat_intel",
                    "critical",
                    0.95,
                    t(INDICATORS, "THREAT_INTEL_MATCH", locale),
                    u.host_unicode or u.input,
                )
            )
        elif u.score >= 0.25:
            codes = ", ".join(f.code for f in u.findings if f.weight > 0)
            indicators.append(
                Indicator(
                    "URL_RISK",
                    "url",
                    _severity(u.score),
                    u.score,
                    t(INDICATORS, "URL_RISK", locale),
                    f"{u.host_unicode or u.input}: {codes}",
                )
            )

    # Model.
    category_scores: dict[str, float] = {}
    p_mal: float | None = None
    model_conf: float | None = None
    if model is not None:
        proba = model.model.predict_proba([raw])[0]
        category_scores = {
            str(c): round(float(p), 4) for c, p in zip(model.model.classes_, proba, strict=True)
        }
        p_mal = round(1.0 - category_scores.get("benign", 0.0), 4)
        model_conf = round(max(category_scores.values()), 4)
        if p_mal >= 0.5:
            indicators.append(
                Indicator(
                    "MODEL_SIGNAL",
                    "model",
                    _severity(p_mal),
                    p_mal,
                    t(INDICATORS, "MODEL_SIGNAL", locale),
                    f"P(non-benign)={p_mal:.2f}",
                )
            )

    tactic = combine_weights(h.weight for h in tactic_hits)
    params = FusionParams.from_manifest(model.manifest) if model is not None else DEFAULT_FUSION
    if p_mal is None:
        text_risk = tactic
    else:
        text_risk = params.model_weight * p_mal + (1 - params.model_weight) * tactic
    risk = round(fuse(p_mal, tactic, url_score, obf, intel_hit, params), 4)
    level = risk_level(risk, params)

    category = _category(level, category_scores, tactic_hits, urls, lang, url_score)
    recs = _recommendations(category, hits, urls, level)
    limits = _limitations(model, lang, norm.text, urls)

    return Assessment(
        category=category,
        risk_level=level,
        risk_score=risk,
        model_confidence=model_conf,
        category_scores=category_scores,
        language=lang,
        indicators=sorted(indicators, key=lambda i: -i.weight),
        urls=urls,
        recommendations=[(c, t(RECOMMENDATIONS, c, locale)) for c in recs],
        limitations=[(c, t(LIMITATIONS, c, locale)) for c in limits],
        components={
            "text": round(text_risk, 4),
            "tactic_rules": tactic,
            "model_p_non_benign": p_mal if p_mal is not None else -1.0,
            "url": url_score,
            "obfuscation": obf,
        },
        model_version=model.version if model else None,
        normalized_length=len(norm.text),
        analysed_text=norm.text,
        thresholds={"medium": params.medium, "high": params.high, "critical": params.critical},
        model_weight=params.model_weight if p_mal is not None else None,
        signals={
            "zero_width": s.zero_width_chars,
            "bidi": s.bidi_controls,
            "mixed_script_words": len(s.mixed_script_words),
            "compat_chars": s.fullwidth_or_compat_chars,
            "spaced_letter_runs": s.spaced_letter_runs,
        },
    )


def _rule_indicator(h: RuleHit, locale: Locale) -> Indicator:
    weight = 0.0 if h.category == "protective" else h.weight
    return Indicator(
        h.rule_id,
        "rule",
        _severity(weight),
        weight,
        t(INDICATORS, h.rule_id, locale),
        h.excerpt,
        h.span,
        h.attack,
    )


def _category(
    level: RiskLevel,
    scores: dict[str, float],
    hits: list[RuleHit],
    urls: list[UrlAnalysis],
    lang: LanguageResult,
    url_score: float,
) -> Category:
    if level == "low":
        if lang.language == "unknown" and not hits and not urls:
            return "unknown"
        return "benign"
    non_benign = {k: v for k, v in scores.items() if k != "benign"}
    if non_benign:
        top, p = max(non_benign.items(), key=lambda kv: kv[1])
        if p >= 0.25:
            return top  # type: ignore[return-value]
    if hits:
        by_cat: defaultdict[str, float] = defaultdict(float)
        for h in hits:
            by_cat[h.category] += h.weight
        return max(by_cat.items(), key=lambda kv: kv[1])[0]  # type: ignore[return-value]
    if url_score >= 0.25:
        return "phishing"
    return "social_engineering"


def _recommendations(
    category: Category, hits: list[RuleHit], urls: list[UrlAnalysis], level: RiskLevel
) -> list[str]:
    if level == "low":
        return ["STAY_ALERT"]
    ids = {h.rule_id for h in hits}
    recs: list[str] = []
    if ids & {"RELATIVE_IN_TROUBLE", "NEW_NUMBER"}:
        recs.append("CALL_RELATIVE_BACK")
    if (
        ids & {"ASK_OTP_CODE", "ASK_CARD_DETAILS", "ASK_LOGIN", "VOTE_REQUEST"}
        or category == "credential_harvesting"
    ):
        recs.append("DONT_SHARE_CODES")
    if (
        ids & {"AUTHORITY_IMPERSONATION", "SAFE_ACCOUNT_TRANSFER", "LOAN_CANCEL_CALL"}
        or category == "impersonation"
    ):
        recs.append("CALL_OFFICIAL_NUMBER")
    if any(u.score >= 0.25 for u in urls):
        recs.append("DONT_OPEN_LINK")
    if ids & {"ADVANCE_FEE", "PRIZE_OR_COMPENSATION"} or category in (
        "financial_fraud",
        "fake_job",
        "fake_scholarship",
    ):
        recs.append("DONT_PAY_FEES")
    if category == "fake_scholarship" or "FAKE_SCHOLARSHIP" in ids:
        recs.append("VERIFY_SCHOLARSHIP")
    if ids & {"ATTACHMENT_LURE", "REMOTE_ACCESS_TOOL"} or category == "malicious_attachment":
        recs.append("DONT_INSTALL")
    recs += ["IF_SHARED_CALL_BANK", "REPORT"]
    return list(dict.fromkeys(recs))


def _limitations(
    model: LoadedModel | None, lang: LanguageResult, text: str, urls: list[UrlAnalysis]
) -> list[str]:
    out = ["CONTEXT_UNKNOWN"]
    if model is None:
        out.append("MODEL_UNAVAILABLE")
    elif model.manifest.get("data", {}).get("kind", "").startswith("synthetic"):
        out.append("SYNTHETIC_MODEL")
    if lang.language == "unknown":
        out.append("UNSUPPORTED_LANGUAGE")
    if len(text) < 25:
        out.append("SHORT_TEXT")
    if urls:
        out += ["NO_ACTIVE_URL_CHECK", "NOT_IN_FEEDS_NOT_SAFE"]
    return out
