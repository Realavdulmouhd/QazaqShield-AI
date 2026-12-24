"""Unicode normalization and obfuscation detection.

The engine never rewrites what the user sees. It produces:

* ``text``      - NFKC-normalized text with invisible format characters removed,
                  Latin look-alike letters inside Cyrillic words put back into
                  Cyrillic, and runs of spaced-out letters joined ("к о д" -> "код");
                  used for language identification, phrase rules and the model.
* ``skeleton``  - a case-folded form in which Latin/Cyrillic look-alike letters
                  are folded to one script; used only for matching protected names.
* ``signals``   - evidence that someone tried to hide content from filters.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache

# Invisible characters used to break up keywords or reorder display.
ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff\u180e\u00ad")
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")

# Cyrillic letters that render like Latin letters (and vice versa). This is a
# deliberately small, audited subset of Unicode confusables (UTS #39) that covers
# the scripts this product supports. Kazakh-specific letters are included where
# they have a Latin twin (і -> i, һ -> h, ү -> y).
CYR_TO_LAT = {
    "а": "a",
    "в": "b",
    "е": "e",
    "к": "k",
    "м": "m",
    "н": "h",
    "о": "o",
    "р": "p",
    "с": "c",
    "т": "t",
    "у": "y",
    "х": "x",
    "і": "i",
    "һ": "h",
    "ү": "y",
    "ј": "j",
    "ѕ": "s",
    "ԁ": "d",
    "ԛ": "q",
    "ԝ": "w",
    "ӏ": "l",
}
_SKELETON_TABLE = str.maketrans(CYR_TO_LAT | {"0": "o", "1": "l", "|": "l"})

# The reverse direction, for repairing Cyrillic words with Latin letters typed in.
# Only letters whose shapes match in that case: lowercase "m" and "n" do not look
# like "м" and "п", so they stay out.
LAT_TO_CYR = str.maketrans(
    {
        "a": "а",
        "c": "с",
        "e": "е",
        "o": "о",
        "p": "р",
        "x": "х",
        "y": "у",
        "k": "к",
        "A": "А",
        "B": "В",
        "C": "С",
        "E": "Е",
        "H": "Н",
        "K": "К",
        "M": "М",
        "O": "О",
        "P": "Р",
        "T": "Т",
        "X": "Х",
        "Y": "У",
    }
)

# Three or more single letters separated by one space: "Н а з о в и т е". Two or
# more spaces end a run, which is how such text keeps its word breaks.
_SPACED_RUN_RE = re.compile(r"(?<![^\W\d_])[^\W\d_](?: [^\W\d_]){2,}(?![^\W\d_])")

_WORD_RE = re.compile(r"\w+", re.UNICODE)


# Called once per character of every message; real text repeats a few hundred characters.
@lru_cache(maxsize=4096)
def script_of(ch: str) -> str | None:
    """Return 'latin', 'cyrillic', 'digit' or None for other characters."""
    if ch.isdigit():
        return "digit"
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if name.startswith("LATIN"):
        return "latin"
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    return "other"


@dataclass(frozen=True, slots=True)
class NormalizationSignals:
    zero_width_chars: int = 0
    bidi_controls: int = 0
    mixed_script_words: tuple[str, ...] = field(default_factory=tuple)
    fullwidth_or_compat_chars: int = 0
    spaced_letter_runs: int = 0

    @property
    def any(self) -> bool:
        return bool(
            self.zero_width_chars
            or self.bidi_controls
            or self.mixed_script_words
            or self.fullwidth_or_compat_chars
            or self.spaced_letter_runs
        )


@dataclass(frozen=True, slots=True)
class NormalizedText:
    original_length: int
    text: str
    skeleton: str
    signals: NormalizationSignals


def mixed_script_words(text: str) -> list[str]:
    """Words that mix Latin and Cyrillic letters, e.g. 'Kаspi' with Cyrillic 'а'.

    Words that are mostly digits are ignored. Legitimate Kazakh-Russian text does
    not mix scripts inside one word, so this is a strong obfuscation signal.
    """
    found: list[str] = []
    for m in _WORD_RE.finditer(text):
        word = m.group()
        scripts = {script_of(c) for c in word} - {None, "digit"}
        if {"latin", "cyrillic"} <= scripts:
            found.append(word)
    return found


def _repair_word(m: re.Match[str]) -> str:
    word = m.group()
    cyr = sum(1 for c in word if script_of(c) == "cyrillic")
    lat = sum(1 for c in word if script_of(c) == "latin")
    if lat and cyr > lat:
        return word.translate(LAT_TO_CYR)
    return word


def repair_lookalikes(text: str) -> str:
    """Put Latin look-alikes back into Cyrillic in words that are mostly Cyrillic.

    "Нaзoвитe кoд" becomes "Назовите код". Words that are mostly Latin ("Kаspi")
    are left alone; the skeleton handles those for brand matching.
    """
    return _WORD_RE.sub(_repair_word, text)


def join_spaced_letters(text: str) -> tuple[str, int]:
    """Join runs of single letters separated by single spaces; count the runs."""
    runs = 0

    def join(m: re.Match[str]) -> str:
        nonlocal runs
        runs += 1
        return m.group().replace(" ", "")

    return _SPACED_RUN_RE.sub(join, text), runs


def skeleton(text: str) -> str:
    return text.casefold().translate(_SKELETON_TABLE)


def normalize(raw: str) -> NormalizedText:
    zw = sum(1 for c in raw if c in ZERO_WIDTH)
    bidi = sum(1 for c in raw if c in BIDI_CONTROLS)
    stripped = "".join(c for c in raw if c not in ZERO_WIDTH and c not in BIDI_CONTROLS)
    nfkc = unicodedata.normalize("NFKC", stripped)
    # Count characters NFKC changed (fullwidth Latin, ligatures, styled math letters).
    compat = sum(1 for c in stripped if unicodedata.normalize("NFKC", c) != c and not c.isspace())
    # Spaced letters are joined before whitespace is collapsed, because a double
    # space is what separates the words inside such text.
    joined, runs = join_spaced_letters(re.sub(r"[\t\f\v]", " ", nfkc))
    collapsed = re.sub(r" {2,}", " ", joined).strip()
    mixed = tuple(dict.fromkeys(mixed_script_words(collapsed)))[:20]
    text = repair_lookalikes(collapsed)
    signals = NormalizationSignals(
        zero_width_chars=zw,
        bidi_controls=bidi,
        mixed_script_words=mixed,
        fullwidth_or_compat_chars=compat,
        spaced_letter_runs=runs,
    )
    return NormalizedText(
        original_length=len(raw), text=text, skeleton=skeleton(text), signals=signals
    )
