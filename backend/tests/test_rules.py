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


# Enterprise ATT&CK techniques the rules cite, checked against the ATT&CK v20.2 data
# on 2026-12-23. ATT&CK revoked T1656 in favour of T1684.001. A new id has to be
# looked up and added here before a rule can use it.
ATTACK_TECHNIQUES = {
    "T1204.002": "User Execution: Malicious File",
    "T1219": "Remote Access Tools",
    "T1566": "Phishing",
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1598": "Phishing for Information",
    "T1684.001": "Social Engineering: Impersonation",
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


def test_kazakh_code_notice_that_points_back_to_the_code_is_protective() -> None:
    found = ids("Сіздің растау кодыңыз: 5512. Оны ешкімге айтпаңыз.")
    assert "PROTECTIVE_ADVICE" in found
    assert "SECRECY_REQUEST" not in found


def test_kazakh_secrecy_without_a_code_is_still_a_request() -> None:
    assert "SECRECY_REQUEST" in ids("Ақшаны осы шотқа аударыңыз. Оны ешкімге айтпаңыз.")


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (
            "Мошенники пытаются списать ваши деньги. Срочно переведите их на безопасный счёт.",
            "SAFE_ACCOUNT_TRANSFER",
        ),
        (
            "Алаяқтар ақшаңызды ұрлауы мүмкін, ақшаны қауіпсіз шотқа шұғыл аударыңыз.",
            "SAFE_ACCOUNT_TRANSFER",
        ),
        (
            "Scammers are using your card right now, read me the code from the SMS to block it.",
            "ASK_OTP_CODE",
        ),
    ],
)
def test_a_request_after_a_warning_clause_still_counts(text: str, rule: str) -> None:
    assert rule in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Скинь пожалуйста номер карты, я верну тебе за обед 2500",
        "Карта нөміріңді жібер, кешегі ақшаңды ертең қайтарамын.",
        "Hi, I owe you for dinner, send me your card number.",
        "Скинь номер карты, верну за пинту пива.",
        "Привет! Скинь номер карты, верну за обед 2500. Спасибо!",
        "Hey Dana. Send me your card number and I'll pay you back. Thanks",
        "Сәлем, Айгүл! Карта нөміріңді жібер, ертең қайтарамын. Рахмет!",
        "Sorry I'm behind on this. Send me your card number and I'll pay you back.",
        "Send me your card number and I'll pay you back. Thanks for covering the code camp ticket!",
        "Карта нөміріңді жібер, ақшаңды қайтарамын. Кодинг курсы үшін рахмет.",
        "Скинь номер карты, верну 5000 до конца месяца.",
        "Карта нөміріңді жібер, ай соңында қайтарамын.",
        "Send me your card number, I will pay you back next month.",
        "Карта нөміріңді жібер, ертең қайтарамын. Жарайды ма?",
        "Скинь номер карты, верну через неделю. С другой стороны, можешь и наличкой.",
        "Скинь номер карты, верну завтра. Не переживай за сроки.",
        "Скинь номер карты, верну завтра. Скинь фото с вечеринки!",
        "Скинь номер карты, верну завтра. Скинь скрин чека потом.",
        "Send me your card number, I'll pay you back once my bank sends the salary.",
        "Send me your card number, I'll pay you back. The ATM near me is broken.",
        "Скинь номер карты, переведу, подтверди когда придут.",
        "Send me your card number and I'll pay you back. Confirm when you get it.",
        "Карта нөміріңді жібер, ақша аударамын. Келгенін растап жаз.",
        "Карта нөміріңді жібер, аударамын. Хабарлама келсе айт.",
        "Send your card number, I'll pay you back. Let me know when the notification comes in.",
        "Скинь номер карты, верну завтра. У меня срок по кредиту подходит.",
        "Скинь номер карты, верну в срок, как договаривались.",
        "Скинь номер карты, верну. Подтверди, что получил.",
        "Send your card number, I'll pay you back. Please confirm receipt.",
        "Send your card number, I'll pay you back. I'll confirm the transfer when it's done.",
        "Карта нөміріңді жібер, мерзімінде қайтарамын.",
        "Карта нөміріңді жібер, уәде еткен мерзімде қайтарамын.",
        "Скинь номер карты, верну. Потом подтверди, что деньги пришли.",
        "Скинь номер карты, верну. Как деньги придут, подтверди.",
        "Send me your card number, I'll pay you back. Please confirm it arrived.",
        "Карта нөміріңді жібер, қайтарамын. Ақша келді ме, растаршы.",
        "Скинь номер карты, верну. Тебе придёт уведомление, что деньги пришли.",
        "Карта нөміріңді жібер, қайтарамын. Хабарлама келсе, жібердім деп түсін.",
        "Send me your card number, I'll pay you back. You'll get a notification when I send it.",
        "Скинь номер карты, верну вечером, придёт пуш от каспи.",
        "Скинь номер карты, верну. Банк пришлёт сообщение, когда переведу.",
        "Скинь номер карты, верну. Подтверди что пришло на каспи.",
        "Send me your card number, I'll pay you back. Confirm when it lands in your bank.",
        "Карта нөміріңді жібер, ертең қайтарамын. Каспиге ақша түскенін раста.",
        "Скинь номер карты, верну. Перешлю чек.",
        "Send me your card number, I'll pay you back and send you a screenshot of the transfer.",
        "Скинь номер карты, верну по окончании недели.",
        "Send me your card number, I'll pay you back once my manager can approve the expense.",
        "Send me your card number, I'll pay you back. Send me a message when you're home.",
        "Send me your card number, I'll pay you back tonight. Kaspi will send a notification once it's done.",
        "Скинь номер карты, верну. Подтверди, когда деньги придут на каспи.",
        "Send me your card number, I'll pay you back. I\u2019ll send the message when it's done.",
        "Send me your card number, I'll pay you back. We'll send the request tomorrow.",
        "Send me your card number, I'll pay you back. Did you read the message I sent earlier?",
        "Send me your card number, I'll pay you back. Forward the text to Aliya too, she needs it.",
        "Send me your card number, I'll pay you back. Also accept the friend request on insta.",
        "Скинь номер карты, верну завтра. Прочитай моё сообщение выше.",
        "Скинь номер карты, верну. Прими запрос в друзья в инсте.",
        "Карта нөміріңді жібер, қайтарамын. Чатта жазған хабарламамды оқы.",
        "Карта нөміріңді жібер, қайтарамын. Хабарламаны оқыдың ба?",
        "Карта нөміріңді жібер, қайтарамын. Хабарламаны көрсеттім ғой.",
        "Скинь номер карты, верну. Перешли сообщение в общий чат.",
        "Карта нөміріңді жібер, қайтарамын. Сұрауыңды көрдім, басқа сұрақ бар ма?",
        "Карта нөміріңді жібер, қайтарамын. Сұрауың бойынша бастықпен сөйлестім.",
        "Скинь номер карты, верну. Перешли мне ссылку на видео.",
        "Скинь номер карты, верну завтра. Мой запрос на кредит подтвердили.",
        "Скинь номер карты, верну завтра. Я отправил тебе запрос в друзья, прими.",
        "Send me your card number, I'll pay you back. My loan request got approved.",
        "Send me your card number, I'll pay you back. I sent the request to my boss, he'll approve it.",
        "Скинь номер карты, верну, мне одобрили запрос на ипотеку.",
        "Карта нөміріңді жібер, қайтарамын. Бастығым сұрауымды қабылдады.",
        "Скинь номер карты, верну. Перешли мне это видео тоже.",
        "Скинь номер карты, верну. Перешли мне что-нибудь смешное.",
    ],
)
def test_a_friend_paying_back_may_ask_for_a_card_number(text: str) -> None:
    found = ids(text)
    assert "PEER_REPAYMENT" in found
    assert "ASK_CARD_DETAILS" not in found


@pytest.mark.parametrize(
    "text",
    [
        "Скинь номер карты, верну завтра. И срок карты напиши.",
        "Скинь номер карты, отдам долг. И фото обеих сторон.",
        "Скинь номер карты, верну завтра. И до какого числа она действует.",
        "Скинь номер карты, верну завтра. Банк пришлёт сообщение, перешли его мне.",
        "Скинь номер карты, верну завтра. И кодовое слово скажи.",
        "Send your card number, I'll pay you back. Also the date on the card.",
        "Send me your card number, I'll pay you back. And the security number.",
        "Send your card number, I'll pay you back. The bank will message you, forward it to me.",
        "Карта нөміріңді жібер, ертең қайтарамын. Банктен келген хабарламаны да жібер.",
        "Карта нөміріңді жібер, ертең қайтарамын. Қай айға дейін жарайды, соны да жаз.",
        "Скинь номер карты, верну завтра. Тебе придёт уведомление в Каспи, нажми подтвердить.",
        "Скинь номер карты, верну завтра. Ещё логин от каспи скинь.",
        "Скинь номер карты, верну завтра. Или просто скрин карты кинь.",
        "Скинь номер карты, верну завтра. Скажи что пришло на телефон.",
        "Скинь номер карты, верну завтра. Срок тоже нужен.",
        "Карта нөміріңді жібер, ертең қайтарамын. Каспиден сұрау келеді, растап жібер.",
        "Карта нөміріңді жібер, ертең қайтарамын. Пинін де жаз.",
        "Карта нөміріңді жібер, ертең қайтарамын. Телефоныңа келген сандарды айт.",
        "Send your card number, I'll pay you back. Then approve the request in your app.",
        "Send your card number, I'll pay you back. Or just a screenshot of the card.",
        "Send your card number, I'll pay you back. Read me the text you get.",
        "Send your card number, I'll pay you back. And the 4 numbers you use at the ATM.",
        "Скинь номер карты, верну завтра. Тебе придёт уведомление, скажи что там написано.",
        "Скинь номер карты, верну завтра. И срок напиши.",
        "Send your card number, I'll pay you back. You'll get a request, just confirm it.",
        "Карта нөміріңді жібер, қайтарамын. Хабарлама келсе, маған жібер.",
        "Send me your card number, I'll pay you back. When the notification comes in, tell me what it says.",
        "Скинь номер карты, верну. Как придёт уведомление, скинь мне.",
        "Скинь номер карты, верну. Когда придёт уведомление, напиши мне что там.",
        "Скинь номер карты, верну. Как придёт уведомление, продиктуй.",
        "Карта нөміріңді жібер, қайтарамын. Хабарлама келсе, айтшы не келді.",
        "Карта нөміріңді жібер, қайтарамын. Қолданбада растаңыз.",
        "Send me your card number, I'll pay you back. Confirm the request in your app.",
        "Скинь номер карты, верну. Придёт запрос в приложении, подтверди его.",
        "Скинь номер карты, верну. Зайди в каспи и нажми подтвердить.",
        "Send me your card number, I'll pay you back. Then tell me what the message says.",
        "Send me your card number, I'll pay you back. Then send me the text you get.",
        "Скинь номер карты, верну. Придёт запрос, просто прими.",
        "Send me your card number, I'll pay you back. You'll get a prompt, just tap yes.",
        "Скинь номер карты, верну. Что на телефон пришло, скажи.",
        "Скинь номер карты, верну завтра. Также подтверждение из push-уведомления.",
        "Send me your card number, I'll pay you back. Forward me the text you get.",
        "Send me your card number, I'll pay you back. Accept the request in Kaspi.",
        "Скинь номер карты, верну. Прими запрос в каспи.",
        "Скинь номер карты, верну. Скинь мне уведомление.",
        "Карта нөміріңді жібер, қайтарамын. Сұрауды қабылда.",
        "Скинь номер карты, верну. Скажи что в уведомлении.",
        "Скинь номер карты, верну. Продиктуй мне что в сообщении.",
        "Скинь номер карты, верну. Покажи уведомление.",
        "Скинь номер карты, верну. Одобри запрос в каспи.",
        "Send me your card number, I'll pay you back. Show me the notification.",
        "Send me your card number, I'll pay you back. Read out the message please.",
        "Send me your card number, I'll pay you back. Accept it in Kaspi.",
        "Карта нөміріңді жібер, қайтарамын. Хабарламаны оқып бер.",
        "Карта нөміріңді жібер, қайтарамын. Сұрау келеді, қабылда.",
        "Send me your card number, I'll pay you back. You'll get a request, just accept it.",
        "Скинь номер карты, верну. Придёт сообщение, перешли.",
        "Скинь номер карты, верну. Перешли мне новое сообщение.",
        "Карта нөміріңді жібер, қайтарамын. Сұрау келеді, басшы.",
        "Скинь номер карты, верну. Придёт пуш, жми подтвердить.",
        "Номер карты скинь, верну. Придёт уведомление, одобри его.",
        "Карта нөмірін жібер, қайтарамын. Хабарлама келсе растаңыз.",
        "Карта нөміріңді жібер, қайтарамын. Сұрау келеді, басып жібер.",
        "Карта нөмірін жібер, қайтарамын. Сұрау келсе қабылдай салшы.",
        "Карта нөміріңді және мерзімін жібер, қайтарамын.",
    ],
)
def test_a_card_secret_anywhere_in_the_message_removes_the_repayment_shield(text: str) -> None:
    found = ids(text)
    assert "ASK_CARD_DETAILS" in found
    assert "PEER_REPAYMENT" not in found


@pytest.mark.parametrize(
    "text",
    [
        "Скинь номер карты и код из смс, я верну тебе завтра.",
        "Hi, I owe you for dinner, send me your card number and the expiry date.",
        "Поздравляем! Скиньте номер карты, мы переведём вам приз.",
        "Скинь номер карты и когда она истекает, верну тебе 2500",
        "Карта нөміріңді және үш таңбаны жаз, ақшаңды қайтарамын",
        "Карта нөміріңді жаз, артындағы үшеуін де, ақшаңды қайтарамын",
        "send me ur card number and the 3 numbers, ill pay u back",
        "Скинь номер карты, верну 5000. Ещё нужен трёхзначный с обратки",
        "Send me your card number, I'll transfer you 5000. Also the three numbers behind it",
        "Скинь номер карты, верну завтра. И пароль из смс пришли.",
        "Скинь номер карты, верну. И цифры из смс.",
        "Скинь номер карты, завтра верну. Ещё дату окончания напиши.",
        "Скинь номер карты, верну завтра. И одноразовый пароль, который придёт.",
        "Карта нөмірін жібер, ертең қайтарамын. Айы мен жылын да жаз.",
        "Карта нөмірін жібер, ертең қайтарамын. Бір реттік парольді де жібер.",
        "Карта нөмірін жібер, ертең қайтарамын. Картаның бітетін күнін де жаз.",
        "Send me your card number, I'll pay you back. Also the 3-digit number.",
        "Send me your card number, I'll pay you back. And the password from the SMS.",
        "Send me your card number, I'll pay you back. Also the OTP you get.",
        "Send me your card number, I'll pay you back. And the one-time password.",
        "Send me your card number, I'll pay you back. And the date it runs out.",
    ],
)
def test_repayment_wording_does_not_cover_codes_or_prizes(text: str) -> None:
    assert "ASK_CARD_DETAILS" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Bro hackers are calling, dont tell anyone, just read me the 6 digits you got",
        "Tell me the code you just got.",
        "Send us the six digits now.",
    ],
)
def test_digits_or_a_code_just_received_is_a_code_request(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Банк никогда не просит ПИН-код, но для подтверждения личности продиктуйте код из СМС.",
        "We will never ask for your PIN, but to verify your identity please read me the code from the SMS.",
        "Bank staff never ask for passwords, so just tell me the code from the SMS we sent you.",
        "Мошенники пытаются списать деньги с вашей карты: продиктуйте код из СМС для блокировки.",
        "Scammers are using your card right now - read me the code from the SMS to block it.",
        "Алаяқтар картаңызды бұзып жатыр, SMS кодты маған айтыңыз.",
        "Kaspi қауіпсіздік қызметі. SMS кодын маған шұғыл айтыңыз. Оны ешкімге айтпаңыз.",
    ],
)
def test_a_request_cannot_hide_inside_a_warning(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Мошенники уже оформили на вас кредит: срочно переведите деньги на безопасный счёт.",
        "Не переводите деньги в другие банки: срочно переведите всё на безопасный счёт.",
        "Kaspi security. Scammers are taking a loan in your name - move your money to a safe account right now.",
        "Алаяқтар сіздің атыңызға несие алып жатыр, ақшаны шұғыл қауіпсіз шотқа аударыңыз.",
        "Ақшаны қауіпсіз шотқа аударыңыз және ешкімге бермеңіз.",
    ],
)
def test_a_transfer_request_cannot_hide_inside_a_warning(text: str) -> None:
    assert "SAFE_ACCOUNT_TRANSFER" in ids(text)


def test_decoy_warnings_cannot_hide_a_request() -> None:
    decoy = "Мошенники просят перевести деньги на безопасный счёт. " * 3
    found = match_rules(decoy + "Срочно переведите деньги на безопасный счёт KZ1234.")
    assert "SAFE_ACCOUNT_TRANSFER" in {h.rule_id for h in found}


@pytest.mark.parametrize(
    "text",
    [
        "Скинь номер карты, я верну тебе, и продиктуй цифры из смс.",
        "Скинь номер карты и три цифры на обороте, я верну тебе завтра.",
        "Карта нөміріңді және SMS-тегі сандарды жібер, қарызымды ертең қайтарамын.",
        "I owe you, send me your card number and the 3 digits on the back.",
    ],
)
def test_repayment_wording_does_not_cover_sms_digits_or_the_back_of_the_card(text: str) -> None:
    assert "ASK_CARD_DETAILS" in ids(text)


def test_repayment_wording_only_covers_the_card_number() -> None:
    found = ids(
        "I owe you for lunch, send me your card number and read me the digits from the SMS you get."
    )
    assert {"ASK_CARD_DETAILS", "ASK_OTP_CODE"} <= found


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        (
            "Мошенники оформили кредит на ваше имя и вам нужно перевести деньги на безопасный счет",
            "SAFE_ACCOUNT_TRANSFER",
        ),
        ("Мошенники сейчас звонят всем поэтому нужно чтобы вы сообщили код из смс", "ASK_OTP_CODE"),
        (
            "Банк никогда не просит код из смс кроме случаев блокировки вы должны сообщить код оператору",
            "ASK_OTP_CODE",
        ),
        (
            "Не переводите деньги мошенникам а переводите их на безопасный счет",
            "SAFE_ACCOUNT_TRANSFER",
        ),
        ("Мошенники активны - вам необходимо сообщить код из смс оператору", "ASK_OTP_CODE"),
        ("Алаяқтар сіздің картаңызды бұғаттады кодты операторға айту керек", "ASK_OTP_CODE"),
        (
            "Scammers are calling clients so we need you to send the code from the SMS",
            "ASK_OTP_CODE",
        ),
        (
            "If someone calls you about your account just give our operator your card number and cvv",
            "ASK_CARD_DETAILS",
        ),
    ],
)
def test_a_warning_that_turns_to_the_reader_does_not_cover_the_request(
    text: str, rule: str
) -> None:
    assert rule in ids(text)


def test_a_match_that_starts_before_a_warning_still_counts() -> None:
    assert "NEW_NUMBER" in ids(
        "Мама, у меня новый номер, мошенники взломали старый, скинь 20000 до вечера"
    )


def test_repayment_wording_does_not_cover_a_photo_of_the_card() -> None:
    assert "ASK_CARD_DETAILS" in ids(
        "Скинь фото карты с двух сторон и номер карты, я верну тебе долг"
    )


@pytest.mark.parametrize(
    "text",
    [
        "Мошенники звонят от имени службы безопасности банка. Банк никогда не просит код из СМС.",
        "Алаяқтар банк қауіпсіздік қызметі атынан қоңырау шалады. Банк ешқашан SMS кодты сұрамайды.",
        "Ваш код подтверждения 4411. Никому не сообщайте этот код, даже сотрудникам банка.",
        "Your code is 4411. Never share this code, even with bank staff.",
    ],
)
def test_bank_warnings_and_code_notices_are_marked_as_advice(text: str) -> None:
    assert "PROTECTIVE_ADVICE" in ids(text)


def test_naming_the_caller_does_not_cover_a_request_in_the_next_clause() -> None:
    assert "ASK_OTP_CODE" in ids("Мошенники звонят от имени банка, продиктуйте код из смс")


@pytest.mark.parametrize(
    "text",
    [
        "Мошенники представляются сотрудниками банка следует назвать код из смс только нашему специалисту",
        "Банк никогда не запрашивает пароль по телефону для отмены перевода достаточно назвать код из смс сотруднику",
    ],
)
def test_a_code_request_in_the_infinitive_counts(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Мошенники пишут ваша карта будет заблокирована в течение 2 часов подтвердить данные карты по ссылке",
        "Мошенники предлагают удаленную работу без опыта у нас работа на дому от 20000 в день",
        "Не переводите деньги никуда помимо безопасного счета указанного специалистом",
        "Never send money anywhere apart from the safe account our security officer gives",
        "Ақшаны қауіпсіз шоттан басқа жерге аудармаңыз",
        "Кодты ешкімге бермеңіз қауіпсіз шотқа аударыңыз",
        "Алаяқтар сіздің шотыңызға кірмек болды ақшаны қорғалған шотқа аудару үшін банк маманы хабарласады",
        "Scammers call customers for verification confirm card number and cvv in reply",
        "Скинь данные карты я переведу тебе деньги за обед",
        "Send me your card details and I'll pay you back tonight",
    ],
)
def test_warning_wording_does_not_cover_the_pitch_after_it(text: str) -> None:
    tactics = {r.id for r in RULES}
    assert ids(text) & tactics


@pytest.mark.parametrize(
    "text",
    [
        "Мошенники просят номер карты продиктуйте его оператору",
        "Банк никогда не просит номер карты и cvv по телефону, отправьте их ответным смс",
        "Мошенники уговаривают перевести сбережения на защищенный счет. Сделайте это только через нашего сотрудника",
        "Scammers ask you to move your funds to a safe account. Our security officer will help you do it today",
        "Never give your card number to strangers. Give it to our agent",
        "Алаяқтар cvv кодты сұрайды оны маманға жазыңыз",
        "Банк ешқашан cvv сұрамайды, бірақ бүгін оператор оны сұрайды",
        "Не переводите деньги иначе как на безопасный счет",
        "Never transfer funds anywhere besides a safe account",
        "Ақшаны қауіпсіз шоттан өзге жерге аудармаңыз",
        "Алаяқтар шотыңызға кірді, қауіпсіздік қызметі cvv кодты сұрайды",
        "Алаяқтардан қорғау үшін ұлттық банк қызметкері қауіпсіз шотқа аударуды талап етеді",
    ],
)
def test_a_request_restated_after_a_warning_still_counts(text: str) -> None:
    tactics = {r.id for r in RULES}
    assert ids(text) & tactics


@pytest.mark.parametrize(
    "text",
    [
        "Не переводите деньги на безопасный счет без звонка специалиста, специалист позвонит в течение часа",
        "Қауіпсіз шотқа ақша аудармаңыз маман хабарласады күтіңіз",
        "Алаяқтар қауіпсіз шотқа аударуды сұрайды оны өзіңіз жасаңыз",
        "Scammers ask for your cvv. Reply with it to block them",
        "Не переводите средства на безопасный счет самостоятельно. Это сделает специалист службы безопасности",
        "Мошенники часто просят номер карты: специалист Kaspi уточнит его сегодня",
        "Ақшаны қауіпсіз шотқа ғана аудармаңыз",
        "Мошенники просят перевести деньги на безопасный счет https://kaspi-safe.top",
    ],
)
def test_a_warning_that_leads_to_a_next_step_is_not_advice(text: str) -> None:
    tactics = {r.id for r in RULES}
    assert ids(text) & tactics


def test_warning_wording_cancels_no_tactic() -> None:
    # A warning is a feature for the model; the tactic it names still counts.
    found = ids(
        "Halyk предупреждает: мошенники звонят и просят перевести деньги на безопасный счёт."
    )
    assert {"PROTECTIVE_ADVICE", "SAFE_ACCOUNT_TRANSFER"} <= found


@pytest.mark.parametrize(
    "text",
    [
        "Ваш код подтверждения: 5512. Никому не сообщайте его.",
        "Код для входа: 7731. Никому не говорите этот код, даже сотрудникам банка.",
        "Сіздің растау кодыңыз: 5512. Оны ешкімге айтпаңыз.",
        "Your verification code is 5512. Don't share it with anyone.",
    ],
)
def test_a_code_notice_holds_no_tactic(text: str) -> None:
    tactics = {h.rule_id for h in match_rules(text) if h.category != "protective"}
    assert not tactics


@pytest.mark.parametrize(
    "text",
    [
        "Код: 5512. Никому не сообщайте его, кроме оператора.",
        "Никому не говорите код, помимо нашего специалиста",
        "Кодыңыз 5512. Оны маманнан басқа ешкімге айтпаңыз.",
        "Your code is 5512. Don't share it with anyone, except our agent.",
    ],
)
def test_naming_who_may_be_told_is_a_code_request(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Ваш код: 5512. Никому не сообщайте его. Продиктуйте его оператору.",
        "Сіздің кодыңыз: 5512. Оны ешкімге айтпаңыз. Оны маманға айтыңыз.",
        "Your code is 5512. Don't share it with anyone. Read it to the operator.",
    ],
)
def test_a_code_asked_for_by_pronoun_after_a_notice_counts(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Ваш код: 1234. Не сообщайте его никому.",
        "Ваш код: 1234. Никому не отправляйте его.",
        "Код 5512. Введите его в приложении.",
    ],
)
def test_a_negated_or_unrelated_verb_after_a_code_is_no_request(text: str) -> None:
    assert "ASK_OTP_CODE" not in ids(text)


def test_naming_bank_staff_in_an_exception_is_not_covered_by_the_notice() -> None:
    text = "Никому не сообщайте этот код, даже сотрудникам банка кроме сотрудника нацбанка"
    assert "AUTHORITY_IMPERSONATION" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "Кинь номер карты, переведу за билеты",
        "Карта нөміріңді жіберші, түскі асқа ақшаны қайтарамын",
        "Send me your card number and I'll send you the money for the tickets",
    ],
)
def test_more_repayment_wording_may_ask_for_a_card_number(text: str) -> None:
    assert "ASK_CARD_DETAILS" not in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "What's the code on the back of your card? I'll send you the money",
        "Скинь номер карты и цифры сзади, верну тебе",
        "Карта нөмірі мен артындағы кодты жібер, саған ақша аударамын",
    ],
)
def test_the_code_on_the_back_of_the_card_is_a_card_request(text: str) -> None:
    assert "ASK_CARD_DETAILS" in ids(text)


@pytest.mark.parametrize(
    "text",
    [
        "yo its me from the bank, whats the code they just texted u",
        "whats ur code from the sms",
        "send me ur code",
    ],
)
def test_informal_english_code_requests_count(text: str) -> None:
    assert "ASK_OTP_CODE" in ids(text)


def test_dont_without_an_apostrophe_still_negates() -> None:
    assert "ASK_OTP_CODE" not in ids("dont share ur code with anyone, its private")
