"""Language identification for Kazakh, Russian and English, including mixed text.

Why not a general-purpose detector? Off-the-shelf tools label whole documents and
confuse Kazakh written in Cyrillic with Russian when a message is short or full of
Russian loanwords, which is the normal case in Kazakhstan. This module scores each
word using evidence that is cheap and auditable:

1. Kazakh-only Cyrillic letters (ә ғ қ ң ө ұ ү һ і) - near-certain Kazakh.
2. Closed-class word lists (pronouns, particles, postpositions) for kk/ru/en.
3. Inflectional endings that are typical of Kazakh or of Russian.
4. Kazakh Latin-alphabet letters (2021 alphabet: á ǵ ı ń ó ú ş ç ğ ü ö).

Words with no evidence are counted as ambiguous for their script and do not vote.
The document result is a distribution, a primary language, and an ``is_mixed``
flag. The ``confidence`` value is the share of evidence for the top language. It
is a heuristic, not a calibrated probability.

Known limitation: integrated Russian loanwords in Kazakh text (e.g. "банк",
"карта") count as Russian evidence only if they carry Russian inflection; a short
Kazakh message made only of loanwords can be labelled Russian.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Literal, cast

from qazaqshield.engine.normalize import script_of

Lang = Literal["kk", "ru", "en"]
LangResult = Literal["kk", "ru", "en", "mixed", "unknown"]
SUPPORTED: tuple[Lang, ...] = ("kk", "ru", "en")

KK_CYR_LETTERS = frozenset("әғқңөұүһі")
KK_LAT_LETTERS = frozenset("áǵıńóúşçğüö")

KK_WORDS = frozenset(
    [
        "мен",
        "сен",
        "ол",
        "біз",
        "сіз",
        "олар",
        "бұл",
        "осы",
        "сол",
        "және",
        "мен",
        "де",
        "да",
        "ма",
        "ме",
        "ба",
        "бе",
        "па",
        "пе",
        "ғой",
        "ғана",
        "үшін",
        "туралы",
        "арқылы",
        "бойынша",
        "дейін",
        "кейін",
        "бері",
        "сияқты",
        "сайын",
        "қарай",
        "жоқ",
        "бар",
        "емес",
        "иә",
        "жоқ",
        "сізге",
        "сізді",
        "сіздің",
        "сенің",
        "менің",
        "біздің",
        "оның",
        "олардың",
        "қазір",
        "тез",
        "бүгін",
        "ертең",
        "keyin",
        "úshin",
        "jáne",
        "bul",
        "men",
        "sen",
        "biz",
        "siz",
        "olar",
        "osy",
        "sol",
        "bar",
        "joq",
        "emes",
        "qazir",
        "búgin",
        "сәлеметсіз",
        "сәлем",
        "рақмет",
        "кешіріңіз",
        "құрметті",
    ]
)
RU_WORDS = frozenset(
    [
        "и",
        "в",
        "во",
        "не",
        "на",
        "я",
        "он",
        "она",
        "оно",
        "мы",
        "вы",
        "они",
        "что",
        "как",
        "это",
        "с",
        "со",
        "к",
        "ко",
        "по",
        "из",
        "за",
        "от",
        "до",
        "для",
        "у",
        "о",
        "об",
        "при",
        "над",
        "под",
        "без",
        "но",
        "а",
        "или",
        "же",
        "ли",
        "бы",
        "то",
        "так",
        "все",
        "всё",
        "ваш",
        "ваша",
        "ваше",
        "ваши",
        "вас",
        "вам",
        "вами",
        "наш",
        "мой",
        "твой",
        "его",
        "ее",
        "её",
        "их",
        "только",
        "уже",
        "еще",
        "ещё",
        "очень",
        "если",
        "когда",
        "чтобы",
        "здравствуйте",
        "уважаемый",
        "уважаемая",
        "клиент",
        "срочно",
        "сегодня",
        "завтра",
        "сейчас",
        "пожалуйста",
    ]
)
EN_WORDS = frozenset(
    [
        "the",
        "a",
        "an",
        "and",
        "or",
        "of",
        "to",
        "in",
        "on",
        "at",
        "for",
        "with",
        "from",
        "by",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "your",
        "you",
        "we",
        "our",
        "us",
        "it",
        "this",
        "that",
        "these",
        "those",
        "please",
        "now",
        "today",
        "click",
        "here",
        "account",
        "verify",
        "dear",
        "hello",
        "hi",
        "will",
        "can",
        "could",
        "should",
        "would",
        "not",
        "no",
        "yes",
        "if",
        "when",
    ]
)

# Endings are checked longest-first; minimum stem length avoids matching short words.
KK_SUFFIXES = (
    "ларыңыз",
    "леріңіз",
    "дарыңыз",
    "деріңіз",
    "тарыңыз",
    "теріңіз",
    "ыңыз",
    "іңіз",
    "ңыз",
    "ңіз",
    "ныз",
    "ніз",
    "ның",
    "нің",
    "дың",
    "дің",
    "тың",
    "тің",
    "лар",
    "лер",
    "дар",
    "дер",
    "тар",
    "тер",
    "ған",
    "ген",
    "қан",
    "кен",
    "ғы",
    "гі",
    "мыз",
    "міз",
    "сыз",
    "сіз",
    "ңыз",
    "ға",
    "ге",
    "қа",
    "ке",
    "на",
    "не",
    "дан",
    "ден",
    "тан",
    "тен",
    "нан",
    "нен",
)
RU_SUFFIXES = (
    "ость",
    "ение",
    "ание",
    "ться",
    "тся",
    "ого",
    "его",
    "ому",
    "ему",
    "ыми",
    "ими",
    "ая",
    "яя",
    "ый",
    "ий",
    "ой",
    "ые",
    "ие",
    "ов",
    "ев",
    "ам",
    "ям",
    "ах",
    "ях",
    "ете",
    "ите",
    "ешь",
    "ишь",
    "ает",
    "яет",
    "ует",
    "ют",
    "ут",
)
EN_SUFFIXES = ("tion", "ing", "ness", "ment", "able", "ed", "ly")

_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)


def _is_urlish(chunk: str) -> bool:
    """Links and e-mail addresses carry no language evidence. Plain string checks
    keep this linear in the input length."""
    if "://" in chunk or "@" in chunk or chunk.casefold().startswith("www."):
        return True
    dot = chunk.find(".")
    return dot != -1 and chunk.find("/", dot + 1) != -1


def _strip_urlish(text: str) -> str:
    return " ".join(c for c in text.split() if not _is_urlish(c))


@dataclass(frozen=True, slots=True)
class LanguageResult:
    language: LangResult
    distribution: dict[str, float]
    confidence: float
    is_mixed: bool
    evidence_tokens: int
    total_tokens: int
    unsupported_script_share: float


def _ends_with(word: str, suffixes: tuple[str, ...], min_stem: int = 2) -> bool:
    # Two-letter endings need a longer stem: Kazakh "адам" must not read as Russian "-ам".
    return any(
        word.endswith(s) and len(word) - len(s) >= (min_stem + 1 if len(s) <= 2 else min_stem)
        for s in suffixes
    )


def score_token(token: str) -> dict[Lang, float]:
    """Return evidence weights for one lower-cased token. Empty dict = no evidence."""
    scripts = {script_of(c) for c in token} - {None}
    if scripts == {"cyrillic"}:
        if any(c in KK_CYR_LETTERS for c in token):
            return {"kk": 3.0}
        if token in KK_WORDS:
            return {"kk": 2.0}
        if token in RU_WORDS:
            return {"ru": 2.0}
        if "ё" in token:
            return {"ru": 0.7}  # ё appears in Kazakh text only inside Russian words
        kk = _ends_with(token, KK_SUFFIXES)
        ru = _ends_with(token, RU_SUFFIXES)
        if kk and not ru:
            return {"kk": 0.7}
        if ru and not kk:
            return {"ru": 0.7}
        # Cyrillic with no distinctive marker: Russian is the more common default in
        # Kazakhstan's digital text, but give it a small weight so Kazakh markers win.
        return {"ru": 0.25, "kk": 0.1}
    if scripts == {"latin"}:
        if any(c in KK_LAT_LETTERS for c in token):
            return {"kk": 2.5}
        if token in KK_WORDS:
            return {"kk": 2.0}
        if token in EN_WORDS:
            return {"en": 2.0}
        if _ends_with(token, EN_SUFFIXES, 3):
            return {"en": 0.7}
        return {"en": 0.3}
    return {}


def identify(text: str) -> LanguageResult:
    cleaned = _strip_urlish(text)
    tokens = [t.casefold() for t in _TOKEN_RE.findall(cleaned)]
    totals: defaultdict[str, float] = defaultdict(float)
    decisive: Counter[str] = Counter()  # tokens with clear evidence (weight >= 0.7)
    evidence_tokens = 0
    other_script = 0
    for tok in tokens:
        if any(script_of(c) == "other" for c in tok):
            other_script += 1
            continue
        weights = score_token(tok)
        if weights:
            evidence_tokens += 1
            for lang, w in weights.items():
                totals[lang] += w
                if w >= 0.7:
                    decisive[lang] += 1
    total_tokens = len(tokens)
    other_share = other_script / total_tokens if total_tokens else 0.0
    mass = sum(totals.values())
    if total_tokens == 0 or mass == 0 or other_share > 0.5:
        return LanguageResult("unknown", {}, 0.0, False, evidence_tokens, total_tokens, other_share)

    dist: dict[str, float] = {
        lang: round(totals[lang] / mass, 4) for lang in SUPPORTED if totals[lang] > 0
    }
    ranked = sorted(dist.items(), key=lambda kv: kv[1], reverse=True)
    top_lang, top_share = ranked[0]
    # Mixed: the minority language has at least two clearly marked words and at least
    # 20% of all clearly marked words. Weighted mass alone fails here, because Kazakh
    # letters are much stronger evidence than Russian endings.
    counts = sorted(decisive.values(), reverse=True)
    n_decisive = sum(counts)
    is_mixed = len(counts) > 1 and counts[1] >= 2 and counts[1] / n_decisive >= 0.2
    language: LangResult = "mixed" if is_mixed else cast(Lang, top_lang)
    if mass < 0.6:  # one or two unmarked words: do not pretend to know
        language = "unknown"
    return LanguageResult(
        language=language,
        distribution=dist,
        confidence=round(top_share, 4),
        is_mixed=is_mixed,
        evidence_tokens=evidence_tokens,
        total_tokens=total_tokens,
        unsupported_script_share=round(other_share, 4),
    )
