"""Text preparation shared by training and inference (one function, no drift)."""

from __future__ import annotations

import re

from qazaqshield.engine.normalize import normalize
from qazaqshield.urlintel.extract import refang

_URL_MASK = re.compile(
    r"(?:https?://|www\.)\S+|(?<![@\w.-])(?:[\w-]{1,63}\.)+[a-zа-я]{2,24}(?::\d+)?(?:/\S*)?",
    re.IGNORECASE,
)
_DIGITS = re.compile(r"\d")


def model_text(raw: str) -> str:
    """Normalize, mask URLs and digits, lower-case.

    URLs are masked because URL risk is scored by the URL analyzer; letting the text
    model memorise domains would leak template identity in the synthetic corpus and
    overfit to yesterday's campaign infrastructure in real data. Digits become '0'
    so amounts and codes do not act as identifiers.
    """
    text = normalize(refang(raw)).text
    text = _URL_MASK.sub(" xurlx ", text)
    text = _DIGITS.sub("0", text)
    return text.casefold()


def model_rule_text(raw: str) -> str:
    """Text the phrase rules run on: re-fanged and normalized, URLs kept."""
    return normalize(refang(raw)).text


class RuleFeatures:
    """sklearn transformer: one column per rule id, value = summed rule weight.

    Lets the classifier learn how much to trust each hand-written tactic rule
    instead of us hard-coding category decisions.
    """

    def __init__(self) -> None:
        from qazaqshield.engine.rules import PROTECTIVE_RULES, RULES

        self.rule_ids = [r.id for r in RULES + PROTECTIVE_RULES]

    def fit(self, X: object, y: object = None) -> RuleFeatures:
        return self

    def transform(self, X: list[str]) -> object:
        import numpy as np
        from scipy import sparse  # type: ignore[import-untyped]

        from qazaqshield.engine.rules import match_rules

        index = {rid: i for i, rid in enumerate(self.rule_ids)}
        rows = np.zeros((len(X), len(self.rule_ids)), dtype=np.float64)
        for r, raw in enumerate(X):
            for hit in match_rules(model_rule_text(raw)):
                rows[r, index[hit.rule_id]] += hit.weight
        return sparse.csr_matrix(rows)

    def get_params(self, deep: bool = True) -> dict[str, object]:
        return {}

    def set_params(self, **params: object) -> RuleFeatures:
        return self
