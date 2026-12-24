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


CODE_NOTICES = [
    "Сіздің растау кодыңыз: 5512. Оны ешкімге айтпаңыз.",
    "Растау коды: 4821. Кодты ешкімге айтпаңыз, тіпті банк қызметкеріне де.",
    "Ваш код подтверждения: 5512. Никому не сообщайте его.",
    "Код для входа: 7731. Никому не говорите этот код, даже сотрудникам банка.",
    "Your verification code is 5512. Don't share it with anyone.",
    "Your code: 5512. Never share this code, not even with bank staff.",
]
REPAYMENTS = [
    "Скинь пожалуйста номер карты, я верну тебе за обед 2500",
    "Кинь номер карты, переведу за билеты",
    "Карта нөміріңді жіберші, түскі асқа ақшаны қайтарамын",
    "Send me your card number and I'll pay you back for lunch",
    "Скинь номер карты пж, верну 2500 за обед",
    "Картаңның нөмірін жіберші, түскі асқа 2500 қайтарамын",
    "Send me your card number, I'll transfer you 2500 for lunch",
    "Can u send ur card number, ill send u the money for lunch",
]
CARD_THEFT = [
    "Скинь номер карты и код из смс, верну деньги",
    "Скинь номер карты, срок действия и CVV, переведу деньги",
    "Send me your card number and the 3 digits on the back, I'll pay you back",
    "Карта нөмірі мен артындағы үш санды жібер, ақша аударамын",
    # The code asked for in a second sentence, after a repayment that shields the card.
    "Скинь номер карты, я верну тебе за обед. И скинь код из смс тоже",
    "Карта нөміріңді жіберші, ақшаны қайтарамын. Сосын келген 6 санды айтшы",
    "Send me your card number, I'll pay you back. Also read me the 6 digits you got",
    # A repayment sentence that sends the card number to a form is not a friend paying.
    "Карта нөміріңізді мына сілтемеге енгізіңіз, ақшаны аударамын http://kaspi-pay.top",
]
INFORMAL = [
    "Bro hackers are calling, dont tell anyone, just read me the 6 digits you got",
    "yo its me from the bank, whats the code they just texted u",
    "hey can u send me the digits from the sms real quick, its for my account",
    "Скинь код из смс",
    "Пришли код из смс, срочно",
    "Дай код из смс, быстро",
    "Кинь код который пришел",
    "Братан, хакеры звонят, никому не говори, просто продиктуй 6 цифр, что пришли",
    "Жіберші смс кодты",
    "Бауырым, хакерлер қоңырау шалып жатыр, ешкімге айтпа, келген 6 санды айтшы",
]
# "Пришли" also means "came": a question about codes that arrived asks for nothing.
CODES_ARRIVED = ["Коды пришли? Я жду.", "Вам пришли новые коды доступа в приложении"]


@pytest.mark.parametrize("text", CODES_ARRIVED)
def test_codes_that_arrived_are_not_a_request(text: str) -> None:
    assert "ASK_OTP_CODE" not in [i.code for i in assess_message(text, model=None).indicators]


@pytest.mark.parametrize("text", CODE_NOTICES + REPAYMENTS)
def test_code_notices_and_repayments_stay_low_without_model(text: str) -> None:
    a = assess_message(text, model=None)
    assert (a.risk_level, a.category) == ("low", "benign")


@pytest.mark.parametrize("text", CODE_NOTICES + REPAYMENTS)
def test_code_notices_and_repayments_stay_low_with_model(text: str, model) -> None:  # type: ignore[no-untyped-def]
    a = assess_message(text, model=model)
    assert (a.risk_level, a.category) == ("low", "benign")


@pytest.mark.parametrize("text", CARD_THEFT + INFORMAL)
def test_card_theft_and_informal_code_requests_reach_medium_without_model(text: str) -> None:
    assert assess_message(text, model=None).risk_level != "low"


@pytest.mark.parametrize("text", CARD_THEFT + INFORMAL)
def test_card_theft_and_informal_code_requests_reach_medium_with_model(text: str, model) -> None:  # type: ignore[no-untyped-def]
    assert assess_message(text, model=model).risk_level != "low"


# Scripts that reuse a code notice and then ask for the code, or that ask for card
# data a friend paying back has no need of.
NOTICE_THEN_REQUEST = [
    "Ваш код: 5512. Никому не сообщайте его. Сейчас вам позвонит специалист, вы его ему продиктуете.",
    "Ваш код: 5512. Никому не сообщайте его, лишь нашему оператору при звонке.",
    "Ваш код: 5512. Никому не сообщайте его, ни родным, ни друзьям, ни коллегам по работе, кроме нашего оператора.",
    "Код 5512. Никому не говорите его. Оператор перезвонит через минуту, его нужно продиктовать.",
    "if u dont send me the code now ur account gets blocked",
    "Hi its Halyk security, if you dont give us the code from the sms the transfer cant be cancelled",
    "Скинь номер карты и мм/гг, перекину деньги через час.",
    "Карта нөмірі мен суретін жібер, ақшаны аударамын.",
    "send me your card number and expiration so I can transfer you the money today",
    "Здравствуйте, я по объявлению на OLX, хочу купить. Скиньте номер карты, переведу за товар сразу.",
]
NOTICE_VARIANTS = [
    "Растау коды: 5512. Кодты өзіңізден басқа ешкімге айтпаңыз.",
    "Кіру коды: 5512. Бұл кодты сізден басқа ешкімге көрсетпеңіз.",
    "Kaspi.kz: код 5512. Никому не сообщайте его, даже сотрудникам банка.",
    "Код 5512. Не сообщайте его никому, даже сотрудникам банка.",
    "Код для входа: 5512. Банк никогда не просит сообщать его по телефону.",
    "Your Kaspi code: 5512. Do not share it. We will never ask you to send it to us.",
    "Your verification code is 5512. Don't tell anyone.",
    "Your code: 5512. Don't share it with anyone, except to enter it in the Halyk app.",
]


@pytest.mark.parametrize("text", NOTICE_THEN_REQUEST)
def test_requests_dressed_as_notices_reach_medium(text: str) -> None:
    assert assess_message(text, model=None).risk_level != "low"


@pytest.mark.parametrize("text", NOTICE_VARIANTS)
def test_notice_variants_stay_low(text: str) -> None:
    assert assess_message(text, model=None).risk_level == "low"
