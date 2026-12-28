"""Worst-case inputs at the maximum length must finish quickly."""

import gc
import os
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
# A joined run of one stem ("кодкод...") made the Kazakh code pattern backtrack, and a
# run of warnings makes every tactic match check every protective span.
EXTRA += [
    "смс-",
    "sms-",
    "хабарлама-",
    "мошенники просят ",
    "алаяқтар ",
    "scammers ask ",
    "код",
    "кодыңыз",
    "мошенники просят на безопасный счёт. ",
    "я верну тебе номер карты. ",
    # The pronoun and exception patterns scan up to 80 characters after each "код".
    "код его ",
    "никому не сообщайте ",
    "кроме ",
    "1. никому не сообщайте его ",
    "кодты оны ",
    "code it ",
    "whats the code ",
    "басқа ешкімге ",
]


# The 2.0 s budget was set on CI runners. On a Windows laptop three of these inputs
# took 2.08 to 3.27 s, so elsewhere the limit only has to catch a blow-up, and the
# scaling test below catches slower growth.
LIMIT = 2.0 if os.environ.get("CI") == "true" else 6.0


def _payload(unit: str, length: int = MAX_TEXT_CHARS) -> str:
    return (unit * (length // len(unit) + 1))[:length]


def _timed(fn: object, *args: object, **kwargs: object) -> float:
    start = time.perf_counter()
    fn(*args, **kwargs)  # type: ignore[operator]
    return time.perf_counter() - start


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_identify_is_fast(unit: str) -> None:
    assert _timed(identify, _payload(unit)) < LIMIT


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_assess_message_is_fast_without_model(unit: str) -> None:
    assert _timed(assess_message, _payload(unit), model=None) < LIMIT


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_assess_message_is_fast_with_model(unit: str, model: LoadedModel) -> None:
    assert _timed(assess_message, _payload(unit), model=model) < LIMIT


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_every_rule_pattern_is_linear(unit: str) -> None:
    text = _payload(unit)
    for rule, lang, pattern in rules._COMPILED:
        took = _timed(lambda p=pattern: list(p.finditer(text)))
        assert took < LIMIT / 10, f"{rule.id}/{lang} took {took:.2f}s on {unit!r}"


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_url_extraction_is_fast(unit: str) -> None:
    assert _timed(extract_urls, _payload(unit)) < LIMIT


@pytest.mark.parametrize("unit", REQUIRED + EXTRA)
def test_assess_message_time_grows_linearly(unit: str) -> None:
    # A fixed limit passes a quadratic pass on a fast machine. Doubling the length
    # of a linear input about doubles the time; a quadratic one quadruples it. At
    # tens of milliseconds one garbage-collector pause can stretch a run by half,
    # so the collector stays off while timing. The two lengths take turns and the
    # fastest of five runs counts, so a burst of load elsewhere slows both or neither.
    short, long = _payload(unit, MAX_TEXT_CHARS // 2), _payload(unit)
    halves, fulls = [], []
    gc.collect()
    gc.disable()
    try:
        for _ in range(5):
            halves.append(_timed(assess_message, short, model=None))
            fulls.append(_timed(assess_message, long, model=None))
    finally:
        gc.enable()
    half, full = min(halves), min(fulls)
    assert full <= 3 * half, f"{unit!r}: {half:.3f}s at half length, {full:.3f}s at full"
