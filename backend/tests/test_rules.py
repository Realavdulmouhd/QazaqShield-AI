import pytest

from qazaqshield.engine.rules import PROTECTIVE_RULES, RULES, match_rules


def ids(text: str) -> set[str]:
    return {h.rule_id for h in match_rules(text)}


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("Назовите код из СМС оператору", "ASK_OTP_CODE"),
        ("Операцияны тоқтату үшін SMS кодты айтыңыз", "ASK_OTP_CODE"),
        ("Please tell us the verification code", "ASK_OTP_CODE"),
        ("To cancel it, tell the operator the verification code we sent by SMS.", "ASK_OTP_CODE"),
        ("введите номер карты и CVV", "ASK_CARD_DETAILS"),
        ("переведите средства на безопасный счёт", "SAFE_ACCOUNT_TRANSFER"),
        ("Ақшаңызды қауіпсіз шотқа аударыңыз", "SAFE_ACCOUNT_TRANSFER"),
        ("Move your savings to a safe account now", "SAFE_ACCOUNT_TRANSFER"),
        ("Никому не говорите о звонке", "SECRECY_REQUEST"),
        ("Бұл қоңырау туралы ешкімге айтпаңыз", "SECRECY_REQUEST"),
        ("Қашықтан жұмыс, тәжірибесіз", "FAKE_JOB_OFFER"),
        ("скачайте AnyDesk и сообщите ID", "REMOTE_ACCESS_TOOL"),
        ("Откройте файл Akt.apk", "ATTACHMENT_LURE"),
        ("Вы выиграли приз", "PRIZE_OR_COMPENSATION"),
    ],
)
def test_rule_fires(text: str, rule: str) -> None:
    assert rule in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Ваш код подтверждения 4821. Никому не сообщайте этот код.",
        "Растау коды: 4821. Бұл кодты ешкімге айтпаңыз.",
        "Your verification code is 4821. Do not share this code with anyone.",
    ],
)
def test_legit_otp_message_is_protective_not_request(text: str) -> None:
    found = ids(text)
    assert "PROTECTIVE_ADVICE" in found
    assert "ASK_OTP_CODE" not in found
    assert "SECRECY_REQUEST" not in found


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("Сыну плохо, я в больнице, срочно переведите деньги на карту", "RELATIVE_IN_TROUBLE"),
        ("Апатқа түстім, тез ақша аударып жіберші", "RELATIVE_IN_TROUBLE"),
        ("I'm in trouble, please send money today", "RELATIVE_IN_TROUBLE"),
        ("Это мой новый номер, займи до пятницы", "NEW_NUMBER"),
        ("Бұл жаңа нөмірім, ақша керек еді", "NEW_NUMBER"),
        ("Lost my phone, new number. Can you send me 200 dollars?", "NEW_NUMBER"),
        ("Оформлен кредит на ваше имя, для отмены позвоните оператору", "LOAN_CANCEL_CALL"),
        ("Несие рәсімделді, бас тарту үшін бізге хабарласыңыз", "LOAN_CANCEL_CALL"),
        ("Your loan was approved. To cancel it, call this number", "LOAN_CANCEL_CALL"),
        ("Отдайте голос за нашу команду в конкурсе", "VOTE_REQUEST"),
        ("Байқауда менің қызыма дауыс беріңізші", "VOTE_REQUEST"),
        ("Please vote for my daughter in the dance contest", "VOTE_REQUEST"),
        ("Продиктуйте цифры из смс", "ASK_OTP_CODE"),
        ("SMS-тегі сандарды айтыңыз", "ASK_OTP_CODE"),
        ("Read me the digits from the SMS", "ASK_OTP_CODE"),
        ("Грант одобрен, оплатите взнос по ссылке", "FAKE_SCHOLARSHIP"),
    ],
)
def test_new_tactic_rules(text: str, rule: str) -> None:
    assert rule in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Мам, я в больнице на приёме, буду в шесть",
        "Это мой новый номер, сохрани",
        "Кредит одобрен, подпишите договор в приложении",
        "Голосование за проект идёт на сайте университета",
        "Не диктуйте никому цифры из смс",
        "Ваш грант на обучение одобрен, приходите в деканат",
        "Write the amount in digits",
    ],
)
def test_new_rules_ignore_ordinary_wording(text: str) -> None:
    found = ids(text)
    assert not found & {
        "RELATIVE_IN_TROUBLE",
        "NEW_NUMBER",
        "LOAN_CANCEL_CALL",
        "VOTE_REQUEST",
        "ASK_OTP_CODE",
        "FAKE_SCHOLARSHIP",
    }


def test_kazakh_bank_warning_is_not_a_code_request() -> None:
    found = ids("Банк ешқашан SMS кодты сұрамайды.")
    assert "ASK_OTP_CODE" not in found
    assert "PROTECTIVE_ADVICE" in found


def test_kazakh_daily_fine_is_not_a_job_offer() -> None:
    assert "FAKE_JOB_OFFER" not in ids("Кітапты уақытында қайтармасаң, күніне 200 теңге айыппұл.")
    assert "FAKE_JOB_OFFER" in ids("Күніне 20 000 теңге табыс, үйден шықпай.")


def test_prize_does_not_match_unrelated_words() -> None:
    assert "PRIZE_OR_COMPENSATION" not in ids("признание заслуг и признаки")


def test_hit_spans_point_into_text() -> None:
    text = "Срочно! Назовите код из СМС"
    for h in match_rules(text):
        assert text[h.span[0] : h.span[1]] == h.excerpt


def test_pathological_input_is_fast() -> None:
    import time

    text = ("код " * 4000) + ("а" * 5000)
    t0 = time.perf_counter()
    match_rules(text)
    assert time.perf_counter() - t0 < 2.0


# Enterprise ATT&CK techniques the rules cite, checked against attack.mitre.org on
# 2026-12-19. A new id has to be looked up and added here before a rule can use it.
ATTACK_TECHNIQUES = {
    "T1204.002": "User Execution: Malicious File",
    "T1219": "Remote Access Software",
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1598": "Phishing for Information",
    "T1656": "Impersonation",
}


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_every_tactic_rule_cites_a_checked_attack_technique(rule) -> None:  # type: ignore[no-untyped-def]
    assert rule.attack
    assert set(rule.attack) <= ATTACK_TECHNIQUES.keys()


def test_protective_advice_cites_no_technique() -> None:
    assert all(not r.attack for r in PROTECTIVE_RULES)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("To cancel it, read me the code from the SMS.", "ASK_OTP_CODE"),
        (
            "Transfer your savings to a reserve account now and tell no one.",
            "SAFE_ACCOUNT_TRANSFER",
        ),
        ("Жинағыңызды резервтік шотқа шұғыл аударыңыз.", "SAFE_ACCOUNT_TRANSFER"),
        ("Pay a 2 000 KZT processing fee to claim it.", "ADVANCE_FEE"),
    ],
)
def test_wording_from_the_learn_page_is_caught(text: str, rule: str) -> None:
    assert rule in ids(text)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("Please read the code of conduct before the meeting.", "ASK_OTP_CODE"),
        ("Can you read me the code of conduct before the meeting?", "ASK_OTP_CODE"),
        ("Please read us the zip code again", "ASK_OTP_CODE"),
        ("Read me the promo code from the flyer", "ASK_OTP_CODE"),
        ("Please pay attention to the travel insurance section of the handbook.", "ADVANCE_FEE"),
        ("Резервный счёт компании пополнен.", "SAFE_ACCOUNT_TRANSFER"),
        ("Компанияның резервтік шотына қаражат түсті.", "SAFE_ACCOUNT_TRANSFER"),
        ("The reserve account was topped up by the company.", "SAFE_ACCOUNT_TRANSFER"),
        ("Do not read me the code; we never ask for it.", "ASK_OTP_CODE"),
        ("You can reserve a table for Friday.", "SAFE_ACCOUNT_TRANSFER"),
        ("Pay at the front desk; there is no fee for children.", "ADVANCE_FEE"),
    ],
)
def test_close_wording_without_the_request_is_ignored(text: str, rule: str) -> None:
    assert rule not in ids(text)
