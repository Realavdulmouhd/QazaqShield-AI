"""Worst-case inputs at the maximum length must finish quickly."""

import time

import pytest

from qazaqshield.engine import rules
from qazaqshield.engine.langid import identify
from qazaqshield.engine.pipeline import MAX_TEXT_CHARS, assess_message
from qazaqshield.ml.registry import LoadedModel
from qazaqshield.urlintel.extract import extract_urls

REQUIRED = [".", "a.", "a", "a-", "@"]
EXTRA = ["а-", "1.", "a/", "a.a/", "http://", "a@a.", "www.", "a ", "\u200ba", "[.]", "-", "_a"]
# Spaced single letters and Latin look-alikes inside Cyrillic words hit the
# letter-joining and look-alike repair passes in normalize.
EXTRA += ["а ", "a а ", "аa", "Кoд ", "к о д  "]


def _payload(unit: str) -> str:
    return (unit * (MAX_TEXT_CHARS // len(unit) + 1))[:MAX_TEXT_CHARS]


def _timed(fn: object, *args: object, **kwargs: object) -> float:
    start = time.perf_counter()
    fn(*args, **kwargs)  # type: ignore[operator]
    return time.perf_counter() - start


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_identify_is_fast(unit: str) -> None:
    assert _timed(identify, _payload(unit)) < 2.0


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_assess_message_is_fast_without_model(unit: str) -> None:
    assert _timed(assess_message, _payload(unit), model=None) < 2.0


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_assess_message_is_fast_with_model(unit: str, model: LoadedModel) -> None:
    assert _timed(assess_message, _payload(unit), model=model) < 2.0


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_every_rule_pattern_is_linear(unit: str) -> None:
    text = _payload(unit)
    for rule, lang, pattern in rules._COMPILED:
        took = _timed(lambda p=pattern: list(p.finditer(text)))
        assert took < 0.2, f"{rule.id}/{lang} took {took:.2f}s on {unit!r}"


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_url_extraction_is_fast(unit: str) -> None:
    assert _timed(extract_urls, _payload(unit)) < 2.0
