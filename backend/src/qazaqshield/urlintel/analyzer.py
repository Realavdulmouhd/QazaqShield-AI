"""Static URL and domain analysis.

This module never makes a network request. It inspects the URL string, the host
name (including internationalized names), and local threat-intelligence records.
Active checks (redirect chains, TLS metadata, DNS) belong in the isolated fetcher
(see ``urlintel.netpolicy``) and are off by default.

Every finding carries a weight in [0, 1]. The URL risk score combines them as
``1 - prod(1 - w)``: independent weak signals add up, and one strong signal is
enough. Weights are hand-set and documented in docs/MODEL_CARD.md; they are not
learned and should be revisited with labelled URL data.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any, Literal
from urllib.parse import unquote, urlsplit

import idna

from qazaqshield.engine.normalize import mixed_script_words, skeleton
from qazaqshield.urlintel.extract import TLD

Severity = Literal["info", "low", "medium", "high", "critical"]


@dataclass(frozen=True, slots=True)
class Finding:
    """``detail`` is an English note for logs and tests. User-facing text comes from
    engine.i18n.FINDINGS by ``code``, filled with ``args``."""

    code: str
    severity: Severity
    weight: float
    detail: str
    evidence: str = ""
    args: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class ThreatMatch:
    source: str
    indicator: str
    kind: str
    first_seen: str | None = None


@dataclass(slots=True)
class UrlAnalysis:
    input: str
    normalized: str | None
    scheme: str | None = None
    host: str | None = None
    host_unicode: str | None = None
    registrable_domain: str | None = None
    subdomain: str | None = None
    suffix: str | None = None
    findings: list[Finding] = field(default_factory=list)
    threat_matches: list[ThreatMatch] = field(default_factory=list)
    official_brand: str | None = None
    impersonated_brand: str | None = None

    @property
    def score(self) -> float:
        return combine_weights(f.weight for f in self.findings)


ThreatLookup = Callable[[Iterable[tuple[str, str]]], list[ThreatMatch]]


def combine_weights(weights: Iterable[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return round(1.0 - p, 4)


@dataclass(frozen=True, slots=True)
class Brand:
    id: str
    name: str
    official: tuple[str, ...]
    labels: tuple[str, ...]


def _load_json(name: str) -> dict[str, Any]:
    text = resources.files("qazaqshield.data").joinpath(name).read_text("utf-8")
    data: dict[str, Any] = json.loads(text)
    return data


@cache
def brands() -> tuple[Brand, ...]:
    return tuple(
        Brand(b["id"], b["name"], tuple(b["official"]), tuple(b["labels"]))
        for b in _load_json("protected_brands.json")["brands"]
    )


@cache
def url_lists() -> dict[str, frozenset[str]]:
    raw = _load_json("url_lists.json")
    return {k: frozenset(v) for k, v in raw.items() if isinstance(v, list)}


def legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse the forms that inet_aton and browsers accept but ip_address rejects:
    one to four parts, each decimal, octal (leading 0) or hex (0x), the last part
    filling the remaining bytes. 127.1, 0177.0.0.1, 0x7f.0.0.1 and 2130706433 all
    mean 127.0.0.1."""
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts.pop()  # trailing dot
    if not 1 <= len(parts) <= 4:
        return None
    nums: list[int] = []
    for p in parts:
        low = p.lower()
        try:
            if low.startswith("0x"):
                n = int(low[2:] or "0", 16)
            elif len(low) > 1 and low.startswith("0"):
                n = int(low[1:], 8)
            elif low.isdigit():
                n = int(low)
            else:
                return None
        except ValueError:
            return None
        nums.append(n)
    *head, last = nums
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = value * 256 + n
    value = value * 256 ** (4 - len(head)) + last
    return ipaddress.IPv4Address(value)


def damerau_levenshtein(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance with an early exit above ``limit``."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _host_to_unicode(host: str) -> tuple[str, bool]:
    """Return (unicode_host, had_punycode). Falls back to the raw host on error."""
    labels = host.split(".")
    had_puny = any(lbl.startswith("xn--") for lbl in labels)
    out = []
    for lbl in labels:
        if lbl.startswith("xn--"):
            try:
                out.append(idna.decode(lbl))
            except idna.IDNAError:
                out.append(lbl)
        else:
            out.append(lbl)
    return ".".join(out), had_puny


def _to_ascii(host: str) -> str | None:
    try:
        return idna.encode(host, uts46=True).decode("ascii")
    except (idna.IDNAError, UnicodeError):
        return None


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


_HOST_TOKEN_SPLIT = re.compile(r"[.\-_]")


def analyze_url(raw: str, threat_lookup: ThreatLookup | None = None) -> UrlAnalysis:
    raw = raw.strip()
    candidate = raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) else "http://" + raw
    result = UrlAnalysis(input=raw, normalized=None)
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").rstrip(".")
        port = parts.port
    except ValueError as exc:
        result.findings.append(Finding("URL_PARSE_ERROR", "medium", 0.3, str(exc)))
        return result
    if not host:
        result.findings.append(Finding("URL_PARSE_ERROR", "medium", 0.3, "no host"))
        return result

    scheme = parts.scheme.lower()
    result.scheme = scheme
    lists = url_lists()

    # Host form.
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        ip = legacy_ipv4(host)
        if ip is not None:
            result.findings.append(
                Finding("OBFUSCATED_IP_HOST", "high", 0.6, "short, octal or hex IP address", host)
            )

    if ip is not None:
        result.host = result.host_unicode = str(ip)
        result.findings.append(
            Finding("IP_LITERAL_HOST", "medium", 0.35, "link uses a raw IP address", str(ip))
        )
        if not ip.is_global:
            result.findings.append(
                Finding("NON_PUBLIC_IP", "medium", 0.2, "address is private or reserved", str(ip))
            )
    else:
        host_unicode, had_puny = _host_to_unicode(host.lower())
        ascii_host = _to_ascii(host_unicode)
        result.host = ascii_host or host.lower()
        result.host_unicode = host_unicode
        ext = TLD(result.host)
        result.suffix = ext.suffix or None
        result.subdomain = ext.subdomain or None
        if ext.domain and ext.suffix:
            result.registrable_domain = f"{ext.domain}.{ext.suffix}"
        if ascii_host is None:
            result.findings.append(
                Finding("INVALID_IDN", "medium", 0.3, "host is not a valid IDNA name", host)
            )
        non_ascii = any(ord(c) > 127 for c in host_unicode)
        if had_puny or non_ascii:
            result.findings.append(
                Finding("IDN_HOST", "low", 0.15, "internationalized domain name", host_unicode)
            )
        mixed = mixed_script_words(host_unicode.replace(".", " ").replace("-", " "))
        if mixed:
            result.findings.append(
                Finding(
                    "MIXED_SCRIPT_HOST",
                    "high",
                    0.6,
                    "host mixes Latin and Cyrillic letters",
                    ", ".join(mixed),
                )
            )
        _brand_checks(result, host_unicode, _host_to_unicode(ext.domain)[0])

        if ext.suffix and ext.suffix.split(".")[-1] in lists["suspicious_tlds"]:
            result.findings.append(
                Finding(
                    "SUSPICIOUS_TLD",
                    "low",
                    0.15,
                    "top-level domain often seen in abuse",
                    ext.suffix,
                )
            )
        if result.registrable_domain in lists["shorteners"]:
            result.findings.append(
                Finding(
                    "URL_SHORTENER",
                    "low",
                    0.25,
                    "shortened link hides the real destination",
                    result.registrable_domain,
                )
            )
        sub_labels = [s for s in (ext.subdomain or "").split(".") if s and s != "www"]
        if len(sub_labels) >= 3:
            result.findings.append(
                Finding(
                    "DEEP_SUBDOMAIN", "low", 0.2, "unusually many subdomain levels", ext.subdomain
                )
            )
        if ext.domain and len(ext.domain) >= 12 and _entropy(ext.domain) > 3.6:
            result.findings.append(
                Finding(
                    "RANDOM_LOOKING_DOMAIN",
                    "low",
                    0.15,
                    "domain looks machine-generated",
                    ext.domain,
                )
            )
        if not ext.suffix:
            result.findings.append(
                Finding("UNKNOWN_SUFFIX", "low", 0.1, "not under a known public suffix", host)
            )

    # URL structure.
    if parts.username or parts.password or "@" in parts.netloc:
        result.findings.append(
            Finding(
                "USERINFO_IN_URL", "high", 0.55, "text before '@' hides the real host", parts.netloc
            )
        )
    if scheme == "http":
        result.findings.append(Finding("NO_TLS", "info", 0.05, "plain HTTP, not HTTPS"))
    elif scheme not in ("https", "http"):
        result.findings.append(Finding("UNUSUAL_SCHEME", "medium", 0.3, "non-web scheme", scheme))
    if port and port not in (80, 443):
        result.findings.append(Finding("NONSTANDARD_PORT", "low", 0.15, "unusual port", str(port)))
    path_q = unquote(parts.path + ("?" + parts.query if parts.query else "")).lower()
    if len(raw) > 200:
        result.findings.append(Finding("LONG_URL", "info", 0.05, "very long URL", str(len(raw))))
    if raw.count("%") >= 10:
        result.findings.append(
            Finding("HEAVY_ENCODING", "low", 0.15, "many percent-encoded characters")
        )
    words = sorted({w for w in lists["credential_path_words"] if w in path_q})
    if words:
        result.findings.append(
            Finding(
                "CREDENTIAL_KEYWORDS_IN_PATH",
                "low",
                0.15,
                "path asks for login, payment or verification",
                ", ".join(words[:5]),
            )
        )
    last_segment = parts.path.rsplit("/", 1)[-1].lower()
    if "." in last_segment and last_segment.rsplit(".", 1)[-1] in lists["dangerous_extensions"]:
        result.findings.append(
            Finding(
                "EXECUTABLE_DOWNLOAD",
                "high",
                0.55,
                "link points to an installable or executable file",
                last_segment,
            )
        )

    result.normalized = _rebuild(scheme, result.host, port, parts.path, parts.query)

    # Threat intelligence.
    if threat_lookup is not None:
        keys: list[tuple[str, str]] = [("url", result.normalized)]
        if result.host:
            keys.append(("domain", result.host))
        if result.registrable_domain and result.registrable_domain != result.host:
            keys.append(("domain", result.registrable_domain))
        if ip is not None:
            keys.append(("ip", str(ip)))
        result.threat_matches = threat_lookup(keys)
        for m in result.threat_matches:
            result.findings.append(
                Finding(
                    "THREAT_INTEL_MATCH",
                    "critical",
                    0.95,
                    f"listed by {m.source} as {m.kind}",
                    m.indicator,
                    (("source", m.source), ("kind", m.kind)),
                )
            )

    if result.official_brand and not result.threat_matches:
        # Strong reassurance would be wrong (official sites get compromised, and
        # redirects can hide on them), so only weak structural signals are cancelled.
        result.findings = [f for f in result.findings if f.weight >= 0.3 or f.code == "NO_TLS"]
    return result


def _rebuild(scheme: str, host: str | None, port: int | None, path: str, query: str) -> str:
    netloc = host or ""
    if port and port not in (80, 443):
        netloc += f":{port}"
    return f"{scheme}://{netloc}{path or '/'}" + (f"?{query}" if query else "")


def _brand_checks(result: UrlAnalysis, host_unicode: str, domain: str) -> None:
    reg = result.registrable_domain or ""
    host_ascii = result.host or ""
    for brand in brands():
        if any(host_ascii == o or host_ascii.endswith("." + o) for o in brand.official):
            result.official_brand = brand.name
            result.findings.append(
                Finding(
                    "OFFICIAL_DOMAIN",
                    "info",
                    0.0,
                    f"domain is on our list of {brand.name} domains",
                    reg,
                    (("brand", brand.name),),
                )
            )
            return

    dom_skel = skeleton(domain)
    tokens = [t for t in _HOST_TOKEN_SPLIT.split(skeleton(host_unicode)) if t]
    for brand in brands():
        official_labels = {TLD(o).domain for o in brand.official}
        for label in set(brand.labels) | official_labels:
            if len(label) < 3:
                continue
            if dom_skel == label and domain != label:
                result.impersonated_brand = brand.name
                result.findings.append(
                    Finding(
                        "HOMOGRAPH_OF_BRAND",
                        "critical",
                        0.85,
                        f"look-alike characters imitate {brand.name}",
                        host_unicode,
                        (("brand", brand.name),),
                    )
                )
                return
            if dom_skel == label:
                # Exact brand label on a different suffix, e.g. kaspi.com / egov.kz.co.
                result.impersonated_brand = brand.name
                result.findings.append(
                    Finding(
                        "BRAND_ON_UNOFFICIAL_DOMAIN",
                        "high",
                        0.6,
                        f"uses the {brand.name} name on a domain not on its list",
                        reg,
                        (("brand", brand.name),),
                    )
                )
                return
            if (
                len(label) >= 5
                and dom_skel not in url_lists()["typosquat_exceptions"]
                and 0 < damerau_levenshtein(dom_skel, label, 2) <= (1 if len(label) < 9 else 2)
            ):
                result.impersonated_brand = brand.name
                result.findings.append(
                    Finding(
                        "TYPOSQUAT_OF_BRAND",
                        "high",
                        0.7,
                        f"domain is one or two edits from {brand.name}",
                        reg,
                        (("brand", brand.name),),
                    )
                )
                return
            if label in tokens or any(_is_lure_compound(t, label) for t in tokens):
                result.impersonated_brand = brand.name
                result.findings.append(
                    Finding(
                        "BRAND_IN_HOST",
                        "high",
                        0.6,
                        f"mentions {brand.name} but is not one of its domains",
                        host_unicode,
                        (("brand", brand.name),),
                    )
                )
                return


_LURE_WORDS = frozenset(
    [
        "bonus",
        "login",
        "secure",
        "pay",
        "online",
        "support",
        "verify",
        "gift",
        "kz",
        "bank",
        "app",
        "id",
        "auth",
        "help",
        "service",
        "promo",
        "cash",
        "card",
        "update",
        "acc",
        "account",
    ]
)


def _is_lure_compound(token: str, label: str) -> bool:
    """'kaspibonus' or 'securekaspi' - a brand glued to a common lure word."""
    if len(label) < 4 or token == label or label not in token:
        return False
    rest = token.replace(label, "", 1)
    return rest in _LURE_WORDS
