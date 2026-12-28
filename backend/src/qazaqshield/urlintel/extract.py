"""Find URLs and bare domains in free text, including defanged forms.

Attackers and security teams both write ``hxxp://evil[.]com``; this module re-fangs those
for analysis. Bare domains (``kaspi-bonus.kz/login``) are accepted only when the
suffix is a real public suffix, so ordinary words with dots are not treated as URLs.
"""

from __future__ import annotations

import re

import tldextract

# Offline extractor: use the Public Suffix List snapshot bundled with tldextract.
# Never fetch the list at request time (no network calls in the request path).
TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_DEFANG = [
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
]

_URL_RE = re.compile(
    r"""(?ix)
    (?:\b(?:https?|ftp)://[^\s<>"'\u00ab\u00bb]+)  # scheme URLs
    | (?:\bwww\.[^\s<>"'\u00ab\u00bb]+)             # www.
    | (?:(?<![@\w.-])                               # bare domain with optional path
        (?:[\w-]{1,63}\.)+[\w-]{2,63}
        (?::\d{2,5})?
        (?:/[^\s<>"'\u00ab\u00bb]*)?)
    """
)
_TRAILING = ".,;:!?)]}>'\"\u00bb"
MAX_URLS = 50


def refang(text: str) -> str:
    for pattern, repl in _DEFANG:
        text = pattern.sub(repl, text)
    return text


def extract_urls(text: str) -> list[str]:
    """Return unique URL-like strings in order of appearance (max ``MAX_URLS``)."""
    found: list[str] = []
    seen: set[str] = set()
    for m in _URL_RE.finditer(refang(text)):
        candidate = m.group().rstrip(_TRAILING)
        if "://" not in candidate and not candidate.lower().startswith("www."):
            host = candidate.split("/", 1)[0].split(":", 1)[0]
            ext = TLD(host)
            if not ext.suffix or not ext.domain or host.replace(".", "").isdigit():
                continue
        if candidate.lower() not in seen:
            seen.add(candidate.lower())
            found.append(candidate)
        if len(found) >= MAX_URLS:
            break
    return found
