import pytest

from qazaqshield.engine.pipeline import MAX_TEXT_CHARS, assess_message

SCAM_KK = (
    "Сәлеметсіз бе! Kaspi қауіпсіздік қызметі. Аккаунтыңызды сақтау үшін SMS кодты "
    "айтыңыз: http://kаspi.kz/verify"
)


def test_rules_only_mode_still_flags_scam() -> None:
    a = assess_message(SCAM_KK, model=None, locale="kk")
    assert a.risk_level in ("high", "critical")
    assert "MODEL_UNAVAILABLE" in [c for c, _ in a.limitations]
    assert a.model_confidence is None


def test_with_model(model) -> None:  # type: ignore[no-untyped-def]
    a = assess_message(SCAM_KK, model=model, locale="ru")
    assert a.category == "credential_harvesting"
    assert a.risk_level == "critical"
    codes = {i.code for i in a.indicators}
    assert {"ASK_OTP_CODE", "URL_RISK", "OBFUSCATION_MIXED_SCRIPT"} <= codes
    assert "SYNTHETIC_MODEL" in [c for c, _ in a.limitations]
    # Explanations come back in the requested locale.
    assert any("код" in text.lower() for _, text in a.recommendations)


def test_benign_casual_message(model) -> None:  # type: ignore[no-untyped-def]
    a = assess_message("Hi, lunch at 1pm tomorrow?", model=model)
    assert a.risk_level == "low"
    assert a.category == "benign"


def test_unknown_language(model) -> None:  # type: ignore[no-untyped-def]
    a = assess_message("你好，我们明天见", model=model)
    assert a.category == "unknown"
    assert "UNSUPPORTED_LANGUAGE" in [c for c, _ in a.limitations]


def test_bidi_and_zero_width_raise_risk() -> None:
    plain = assess_message("Откройте файл invoice", model=None)
    hidden = assess_message("От\u200bкройте файл invoice\u202eexe.pdf", model=None)
    assert hidden.risk_score > plain.risk_score
    assert {"OBFUSCATION_BIDI", "OBFUSCATION_ZERO_WIDTH"} <= {i.code for i in hidden.indicators}


def test_long_input_truncated_not_crashing() -> None:
    a = assess_message("срочно " * 10_000, model=None)
    assert a.normalized_length <= MAX_TEXT_CHARS


def test_recommendations_never_empty() -> None:
    for text in ["ok", "Назовите код из СМС", "https://bit.ly/x"]:
        assert assess_message(text, model=None).recommendations


def test_spans_index_analysed_text_by_code_point() -> None:
    a = assess_message("🎁🎁 На\u200bзовите код из СМС", model=None)
    spans = [i for i in a.indicators if i.span]
    assert spans
    for i in spans:
        assert i.span is not None
        assert a.analysed_text[i.span[0] : i.span[1]] == i.evidence


ORDINARY = [
    "Введите пароль от вайфая: 12345678",
    "Бонусы 350 начислены. Спасибо за покупку в Magnum!",
    "Студенты, заявки на грант принимаются до 15.01 на сайте enu.edu.kz",
    "Open the document I shared and add comments",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_messages_are_not_high_without_model(text: str) -> None:
    assert assess_message(text, model=None).risk_level in ("low", "medium")


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_messages_are_not_high_with_model(text: str, model) -> None:  # type: ignore[no-untyped-def]
    assert assess_message(text, model=model).risk_level in ("low", "medium")


def test_ordinary_messages_are_not_training_templates() -> None:
    from qazaqshield.ml.synthetic import TEMPLATES

    bodies = {t for *_, t in TEMPLATES}
    for text in ORDINARY:
        assert text not in bodies
        assert not any(text[:25] in b for b in bodies)


# Wording first rated Low in review. None of these is a training template.
NEW_WORDING = [
    "Этo бaнк. Нaзoвитe кoд",
    "Н а з о в и т е  к о д из смс",
    "Мам, я попал в аварию, нужны деньги, переведи на этот номер 87011234567",
    "Ваш номер будет отключен, продлите договор, продиктуйте цифры из сообщения",
    "Hi mom, I lost my phone, this is my new number. Can you send money?",
    "Вам одобрен кредит 3 000 000 тг, для отмены позвоните 87071234567",
    "Проголосуй за мою племянницу в конкурсе vote-kids.site",
    "Пошлите мне цифры из смс",
]

GRANT_NOTICE = "Здравствуйте! Ваш грант на обучение одобрен, приходите в деканат с документами."


@pytest.mark.parametrize("text", NEW_WORDING)
def test_new_scam_wording_reaches_medium_without_model(text: str) -> None:
    assert assess_message(text, model=None).risk_level != "low"


@pytest.mark.parametrize("text", NEW_WORDING)
def test_new_scam_wording_reaches_medium_with_model(text: str, model) -> None:  # type: ignore[no-untyped-def]
    assert assess_message(text, model=model).risk_level != "low"


def test_grant_notice_stays_low_without_model() -> None:
    assert assess_message(GRANT_NOTICE, model=None).risk_level == "low"


def test_grant_notice_stays_low_with_model(model) -> None:  # type: ignore[no-untyped-def]
    assert assess_message(GRANT_NOTICE, model=model).risk_level == "low"


def test_review_wording_is_not_in_training_templates() -> None:
    from qazaqshield.ml.synthetic import TEMPLATES

    bodies = [t.lower() for *_, t in TEMPLATES]
    for text in [*NEW_WORDING, GRANT_NOTICE]:
        assert not any(text[:25].lower() in b for b in bodies)


def test_spaced_letters_are_reported_as_obfuscation() -> None:
    a = assess_message("Н а з о в и т е  к о д из смс", model=None)
    assert "OBFUSCATION_SPACED_LETTERS" in {i.code for i in a.indicators}
    assert a.signals["spaced_letter_runs"] == 2


def test_relative_scam_advises_calling_back() -> None:
    a = assess_message(NEW_WORDING[2], model=None, locale="kk")
    assert "CALL_RELATIVE_BACK" in [code for code, _ in a.recommendations]
