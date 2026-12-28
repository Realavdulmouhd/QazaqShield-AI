"""MITRE ATT&CK Enterprise techniques behind the rules and the link findings.

Every id and name below was checked against the ATT&CK v20.2 STIX data published by
MITRE on 2026-12-23. ATT&CK revoked T1656 (Impersonation) in favour of T1684.001.
"""

from __future__ import annotations

from qazaqshield.engine.rules import RULES

ATTACK_VERSION = "20.2"

TECHNIQUES: dict[str, str] = {
    "T1204.001": "User Execution: Malicious Link",
    "T1204.002": "User Execution: Malicious File",
    "T1219": "Remote Access Tools",
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1583.001": "Acquire Infrastructure: Domains",
    "T1598": "Phishing for Information",
    "T1684.001": "Social Engineering: Impersonation",
}

# A link finding names what the sender did to the link. Look-alike and brand domains
# had to be registered (T1583.001); every risky link in a message is a spearphishing
# link that relies on the reader opening it (T1566.002, T1204.001). Findings that only
# describe the link's shape, such as length or encoding, map to nothing.
_LINK = ("T1566.002", "T1204.001")
_DOMAIN = ("T1583.001", *_LINK)
URL_FINDINGS: dict[str, tuple[str, ...]] = {
    "BRAND_IN_HOST": _DOMAIN,
    "BRAND_ON_UNOFFICIAL_DOMAIN": _DOMAIN,
    "HOMOGRAPH_OF_BRAND": _DOMAIN,
    "TYPOSQUAT_OF_BRAND": _DOMAIN,
    "MIXED_SCRIPT_HOST": _DOMAIN,
    "RANDOM_LOOKING_DOMAIN": _DOMAIN,
    "CREDENTIAL_KEYWORDS_IN_PATH": ("T1598", *_LINK),
    "URL_SHORTENER": _LINK,
    "USERINFO_IN_URL": _LINK,
    "SUSPICIOUS_TLD": _LINK,
    "THREAT_INTEL_MATCH": _LINK,
    "EXECUTABLE_DOWNLOAD": ("T1204.002", "T1566.002"),
    "URL_RISK": _LINK,
}

RULE_TECHNIQUES: dict[str, tuple[str, ...]] = {r.id: r.attack for r in RULES}


def techniques_for(code: str) -> tuple[str, ...]:
    """Techniques for a stored indicator code, from a rule or a link finding."""
    return RULE_TECHNIQUES.get(code) or URL_FINDINGS.get(code, ())


def technique_url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/")
