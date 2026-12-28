"""Multilingual phrase rules for social-engineering tactics.

Each rule targets a *tactic* (asking for a one-time code, creating urgency, posing
as a bank) rather than a single scam script, so it keeps working when wording
changes. Patterns are written per language against stems, because Kazakh and
Russian inflect heavily (код / кода / коды; құпия сөз / құпия сөзіңізді).

Rules give evidence for the explanation and features for risk scoring. They never
decide the category alone; see ``engine.pipeline``.

ATT&CK references are to Enterprise techniques the tactic supports:
T1566 Phishing (.001 attachment, .002 link), T1598 Phishing for Information,
T1204 User Execution (.002 malicious file), T1219 Remote Access Tools,
T1656 Impersonation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

Category = Literal[
    "credential_harvesting",
    "financial_fraud",
    "impersonation",
    "fake_job",
    "fake_scholarship",
    "malicious_attachment",
    "social_engineering",
    "phishing",
    "protective",
]


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    category: Category
    weight: float
    attack: tuple[str, ...]
    patterns: dict[str, tuple[str, ...]]  # lang -> regexes (matched case-insensitively)


@dataclass(frozen=True, slots=True)
class RuleHit:
    rule_id: str
    category: Category
    weight: float
    attack: tuple[str, ...]
    language: str
    span: tuple[int, int]
    excerpt: str


B = r"(?<![\w])"  # word start that works for Cyrillic (\b is fine too, kept explicit)
# Negated requests ("не сообщайте код", "don't share the code") are protective advice.
# Python look-behinds are fixed-width, so each negator gets its own.
NOT_RU = r"(?<!не\s)(?<!не\s\s)"
NOT_EN = r"(?<!not\s)(?<!never\s)(?<!n't\s)"

RULES: tuple[Rule, ...] = (
    Rule(
        "ASK_OTP_CODE",
        "credential_harvesting",
        0.55,
        ("T1598",),
        {
            "ru": (
                NOT_RU + B + r"(назов\w*|сообщ\w*|продиктуй\w*|отправ\w*|скаж\w*)\s+"
                r"(\w+\s+){0,3}(код\w*|пароль\w*|cvv|cvc|пин)",
                B + r"(какой|какие)\s+код\w*\s+(пришел|пришёл|пришли)",
                # "Dictate the digits from the message": the code without the word "code".
                NOT_RU + B + r"(назов\w*|сообщ\w*|продиктуй\w*|отправ\w*|скаж\w*|пошл\w*|"
                r"пришл\w*|перешл\w*|скинь\w*)\s+(\w+\s+){0,2}(цифр\w*|числ\w*)\s+(из|с|в)\s+"
                r"(смс|sms|сообщени\w*)",
            ),
            "kk": (
                B + r"(код\w*|құпия\s+сөз\w*)\s*(\w+\s+){0,2}(айт(?!па|пау)\w*|"
                r"жібер(?!ме)\w*|хабарла(?!ма)\w*)",
                B + r"(смс|sms|хабарлама)[\w-]*\s+(\w+\s+)?(сан\w*|цифр\w*)\s+(\w+\s+){0,2}"
                r"(айт(?!па|пау)\w*|жібер(?!ме)\w*|жаз(?!ба|бау)\w*)",
            ),
            "en": (
                NOT_EN + r"\b(send|tell|share|give)\s+(us\s+|me\s+|(the\s+|our\s+)?"
                r"(operator|agent|caller|manager|specialist|employee|officer)\s+)?"
                r"(the\s+|your\s+|this\s+)?(\w+\s+)?(code|otp|pin|cvv|password)\b",
                NOT_EN + r"\bread\s+(me|us)\s+(the\s+|your\s+|that\s+)?"
                r"(sms\s+|verification\s+|confirmation\s+|security\s+|one[- ]time\s+|bank\s+)?"
                r"(code|otp|pin|password)\b(?!\s+of\b)(?=.{0,40}\b(sms|text|message|bank|card)\b)",
                NOT_EN + r"\b(read|tell|send|give)\s+(me\s+|us\s+)?(the\s+)?(digits|numbers)\s+"
                r"(from|in)\s+(the\s+|that\s+|this\s+)?(sms|text|message)\b",
            ),
        },
    ),
    Rule(
        "ASK_CARD_DETAILS",
        "credential_harvesting",
        0.5,
        ("T1598",),
        {
            "ru": (
                B + r"(номер\w*\s+карт\w*|cvv|cvc|срок\w*\s+действия\s+карт\w*|"
                r"данн\w+\s+(ваш\w+\s+)?карт\w*|реквизит\w*\s+карт\w*)",
            ),
            "kk": (B + r"карта\s*(\w+\s+){0,1}(нөмір\w*|деректер\w*|мәлімет\w*)", B + r"(cvv|cvc)"),
            "en": (r"\b(card\s+number|cvv|cvc|expiry\s+date|card\s+details)\b",),
        },
    ),
    Rule(
        "ASK_LOGIN",
        "credential_harvesting",
        0.35,
        ("T1598", "T1566.002"),
        {
            "ru": (
                B + r"(подтверд\w*|верифиц\w*|обнов\w*|восстанов\w*)\s+(\w+\s+){0,2}"
                r"(аккаунт\w*|учетн\w+|учётн\w+|данн\w+|доступ\w*|личн\w+\s+кабинет\w*)",
                B + r"(войд\w*|войти|авторизу\w*)\s+(\w+\s+){0,3}(по\s+ссылке|на\s+сайте)",
            ),
            "kk": (
                B + r"(аккаунт\w*|жеке\s+кабинет\w*|деректер\w*)\s+(\w+\s+){0,2}"
                r"(растаңыз|растау\w*|жаңарт\w*|қалпына)",
            ),
            "en": (
                r"\b(verify|confirm|update|restore|unlock|validate)\s+(\w+\s+){0,2}"
                r"(account|identity|login|credentials|details|mailbox|password)\b",
                r"\b(log\s?in|sign\s?in)\s+(\w+\s+){0,2}(below|here|link|now)\b",
            ),
        },
    ),
    Rule(
        "URGENCY_OR_THREAT",
        "social_engineering",
        0.25,
        ("T1566",),
        {
            "ru": (
                B + r"(срочно|немедленно|в\s+течени\w+\s+\d+\s+(час|минут)\w*|"
                r"последн\w+\s+предупрежд\w*|будет\s+заблокир\w*|заблокирован\w*|"
                r"приостановлен\w*|списан\w*)",
            ),
            "kk": (
                B + r"(шұғыл|жедел|тез\s+арада|бұғатта\w*|бұғатта\w*|"
                r"\d+\s+сағат\s+ішінде|соңғы\s+ескерту\w*|тоқтатыл\w*)",
            ),
            "en": (
                r"\b(urgent\w*|immediately|within\s+\d+\s+(hours?|minutes?)|final\s+(notice|warning)|"
                r"will\s+be\s+(suspended|blocked|closed|deleted)|suspended|locked)\b",
            ),
        },
    ),
    Rule(
        "SECRECY_REQUEST",
        "social_engineering",
        0.35,
        ("T1566",),
        {
            "ru": (
                B
                + r"(никому\s+не\s+(говорит|сообща|рассказыва)\w*+(?!\s+(этот\s+|эти\s+)?(код|пароль|данные))|не\s+сообщайте\s+"
                r"(родственник|близк|сотрудник)\w*|это\s+конфиденциальн\w*)",
                B + r"не\s+(кладите|кладите\s+трубку|завершайте\s+звонок)",
            ),
            "kk": (
                r"(?<!кодты\s)(?<!кодты\s\s)" + B + r"(ешкімге\s+(айтпа|хабарлама)\w*|"
                r"құпия\s+сақта\w*)",
            ),
            "en": (
                r"\b(do\s+not|don'?t)\s+(tell|inform|share\s+this\s+with)\s+(anyone|your\s+bank|"
                r"family)\b",
                r"\bkeep\s+this\s+(confidential|secret)\b",
            ),
        },
    ),
    Rule(
        "AUTHORITY_IMPERSONATION",
        "impersonation",
        0.35,
        ("T1656",),
        {
            "ru": (
                B + r"(служб\w+\s+безопасности\s+(банк\w*|kaspi|халык)|сотрудник\w*\s+"
                r"(банк\w*|полиц\w*|кнб|финмониторинг\w*|нацбанк\w*)|"
                r"(национальн\w+|нац)\s*банк\w*|финмониторинг\w*|кнб|прокуратур\w*|"
                r"следовател\w*|киберпол\w*)",
            ),
            "kk": (
                B + r"(банк\w*\s+қауіпсіздік\s+қызмет\w*|ұлттық\s+банк\w*|"
                r"полиция\w*|қаржы\s+мониторинг\w*|ұқк|прокуратура\w*|тергеуші\w*)",
            ),
            "en": (
                r"\b(bank'?s?\s+security\s+(team|service|department)|fraud\s+department|"
                r"national\s+bank|police|tax\s+(office|authority)|it\s+support\s+team|"
                r"helpdesk)\b",
            ),
        },
    ),
    Rule(
        "SAFE_ACCOUNT_TRANSFER",
        "financial_fraud",
        0.6,
        ("T1656",),
        {
            "ru": (
                # A reserve account is ordinary business wording; only a request to move
                # money into one counts.
                B + r"(безопасн\w+|защищ\w+)\s+сч[её]т\w*",
                B + r"перевед\w*\s+(\w+\s+){0,3}(деньги|средства|сбережени\w*)\s+(\w+\s+){0,2}"
                r"(на\s+)?(безопасн|защищ|новый|резервн)\w*",
            ),
            "kk": (
                B + r"(қауіпсіз|қорғалған)\s+шот\w*",
                B + r"резервтік\s+шот\w*\s+(\w+\s+){0,2}?аудар\w*",
                B + r"аудар\w*\s+(\w+\s+){0,2}?резервтік\s+шот\w*",
            ),
            "en": (
                r"\bsafe\s+account\b",
                r"\b(move|transfer)\s+(your\s+)?(money|funds|savings)\s+to\s+"
                r"(a\s+)?(safe|secure|protected|reserve|new)\b",
            ),
        },
    ),
    Rule(
        "RELATIVE_IN_TROUBLE",
        "impersonation",
        0.45,
        ("T1656",),
        {
            # Trouble first, then money within a few words: "попал в аварию, нужны деньги".
            "ru": (
                B + r"(попал\w*\s+в\s+(аварию|дтп|больниц\w*|полици\w*|беду)|"
                r"меня\s+(задержал\w*|забрал\w*\s+в\s+полици\w*)|я\s+в\s+больниц\w*|"
                r"сбил\w*\s+человек\w*)\W+(\w+\W+){0,8}?(деньг\w*|переведи\w*|переведите|"
                r"скинь\w*|займи\w*|перевод\w*)",
            ),
            "kk": (
                B + r"(апатқа\s+түс\w*|ауруханада\w*|полиция\w*\s+ұста\w*|"
                r"қиын\s+жағдай\w*)\W+(\w+\W+){0,8}?(ақша\w*|аудар\w*|салып\s+жібер\w*)",
            ),
            "en": (
                r"\b(had\s+an\s+accident|in\s+(the\s+)?hospital|been\s+arrested|"
                r"in\s+(big\s+)?trouble|police\s+(have|took)\s+me)\W+(\w+\W+){0,8}?"
                r"(money|send|transfer|wire|lend)\b",
            ),
        },
    ),
    Rule(
        "NEW_NUMBER",
        "impersonation",
        0.45,
        ("T1656",),
        {
            # "Lost my phone, this is my new number" followed by a money request.
            "ru": (
                B + r"(нов\w+\s+номер\w*|потерял\w*\s+телефон\w*|телефон\w*\s+"
                r"(сломал\w*|разбил\w*|украли))\W+(\w+\W+){0,10}?(переведи\w*|переведите|"
                r"скинь\w*|займи\w*|деньг\w*)",
            ),
            "kk": (
                B + r"(жаңа\s+нөмір\w*|телефон\w*\s+(жоғалт\w*|сынды\w*|сындыр\w*|"
                r"ұрлат\w*))\W+(\w+\W+){0,10}?(ақша\w*|аудар\w*|салып\s+жібер\w*)",
            ),
            "en": (
                r"\b(new\s+number|lost\s+my\s+phone|broke\s+my\s+phone|phone\s+(is\s+)?"
                r"(broken|stolen))\W+(\w+\W+){0,10}?(send|transfer|wire|lend)\s+(me\s+)?"
                r"(some\s+)?(money|cash|\$?\d+)",
            ),
        },
    ),
    Rule(
        "LOAN_CANCEL_CALL",
        "financial_fraud",
        0.4,
        ("T1656",),
        {
            # A loan "in your name" and a number to call to cancel it.
            "ru": (
                B + r"(одобрен\w*\s+(кредит|займ)\w*|(кредит|займ)\w*\s+(\w+\s+){0,3}одобрен\w*|"
                r"оформлен\w*\s+(кредит|займ)\w*|заявк\w*\s+на\s+(кредит|займ)\w*)\W+"
                r"(\w+\W+){0,8}?(для\s+отмен\w*|чтобы\s+отменить|отмените)\W+(\w+\W+){0,6}?"
                r"(позвонит\w*|перезвонит\w*|свяжит\w*|напишит\w*|перейдит\w*)",
            ),
            "kk": (
                B + r"(несие\w*|кредит\w*)\s+(\w+\s+){0,3}(рәсімдел\w*|мақұлдан\w*|бекітіл\w*)\W+"
                r"(\w+\W+){0,8}?(бас\s+тарту|болдырмау|тоқтату)\s+үшін\W+(\w+\W+){0,6}?"
                r"(қоңырау\s+шал\w*|хабарлас\w*|жазыңыз|өтіңіз)",
            ),
            "en": (
                r"\b(loan|credit)\s+(\w+\s+){0,6}(approved|issued|opened)\W+(\w+\W+){0,8}?"
                r"(to\s+cancel|cancel\s+it)\W+(\w+\W+){0,6}?(call|contact|text|click)\b",
            ),
        },
    ),
    Rule(
        "VOTE_REQUEST",
        "phishing",
        0.35,
        ("T1566.002",),
        {
            # "Vote for my niece in a contest" links usually lead to a page that asks for
            # a phone number and the code from the SMS.
            "ru": (
                B + r"(проголосуй\w*|голосуй\w*|отда\w*\s+(свой\s+)?голос)\W+(\w+\W+){0,6}?"
                r"(конкурс\w*|голосовани\w*|ссылк\w*)",
                B + r"(конкурс\w*)\W+(\w+\W+){0,6}?(проголосуй\w*|голосуй\w*)",
            ),
            "kk": (
                B + r"(дауыс\s+бер\w*)\W+(\w+\W+){0,6}?(байқау\w*|конкурс\w*|сілтеме\w*)",
                B + r"(байқау\w*|конкурс\w*)\W+(\w+\W+){0,6}?дауыс\s+бер\w*",
            ),
            "en": (r"\bvote\s+for\s+(my|our)\W+(\w+\W+){0,6}?(contest|competition|link)\b",),
        },
    ),
    Rule(
        "PRIZE_OR_COMPENSATION",
        "financial_fraud",
        0.35,
        ("T1566",),
        {
            "ru": (
                B + r"(вы\s+выиграл\w*|ваш\s+выигрыш|приз(а|ы|ов|ом|у)?(?!\w)|компенсаци\w*|"
                r"положен\w*\s+выплат\w*|возврат\s+(средств|налог)\w*|"
                r"розыгрыш\w*|получите\s+\d[\d\s]*\s*(тг|тенге|₸|руб))",
            ),
            "kk": (
                B + r"(ұтып\s+алд\w*|ұтыс\w*|сыйлық\w*|өтемақы\w*|"
                r"төлем\s+алу\w*|жүлде\w*)",
            ),
            "en": (
                r"\b(you\s+(have\s+)?won|winner|prize|compensation|"
                r"claim\s+your|gift\s+card)\b",
            ),
        },
    ),
    Rule(
        "ADVANCE_FEE",
        "financial_fraud",
        0.4,
        ("T1566",),
        {
            "ru": (
                B + r"(оплатит\w*|внесит\w*|перевед\w*)\s+(\w+\s+){0,3}"
                r"(комисси\w*|пошлин\w*|страховк\w*|взнос\w*|за\s+доставк\w*|"
                r"за\s+оформлени\w*|депозит\w*)",
            ),
            "kk": (
                B + r"(комиссия\w*|алым\w*|жарна\w*|кепілақы\w*|депозит\w*)\s+(\w+\s+){0,2}"
                r"(төле\w*|аудар\w*|салу\w*)",
            ),
            "en": (
                r"\b(pay|transfer|send)\s+(?!attention\b|tribute\b|respect\b)(\w+\s+){0,5}?"
                r"(fee|deposit|customs|insurance|"
                r"processing\s+charge)\b",
            ),
        },
    ),
    Rule(
        "INVESTMENT_PROMISE",
        "financial_fraud",
        0.35,
        ("T1566",),
        {
            "ru": (
                B + r"(гарантированн\w+\s+доход\w*|пассивн\w+\s+доход\w*|"
                r"доход\w*\s+от\s+\d+\s*%|\d+\s*%\s+(в\s+день|в\s+неделю|в\s+месяц)|"
                r"инвестиц\w*\s+в\s+(крипт\w*|акци\w*)|без\s+риска)",
            ),
            "kk": (
                B + r"(кепілдендірілген\s+табыс\w*|пассивті\s+табыс\w*|"
                r"күніне\s+\d+\s*%|тәуекелсіз)",
            ),
            "en": (
                r"\b(guaranteed\s+(returns?|profit|income)|passive\s+income|\d+\s*%\s+"
                r"(daily|per\s+day|a\s+week)|risk[- ]free)\b",
            ),
        },
    ),
    Rule(
        "FAKE_JOB_OFFER",
        "fake_job",
        0.4,
        ("T1566",),
        {
            "ru": (
                B + r"(удал[её]нн\w+\s+работ\w*|работ\w*\s+на\s+дому|подработк\w*|"
                r"оплата\s+за\s+(лайк|отзыв|задани)\w*|заработ\w*\s+от\s+\d+|"
                r"без\s+опыта)",
            ),
            "kk": (
                B + r"(қашықтан\s+жұмыс\w*|үйден\s+жұмыс\w*|қосымша\s+табыс\w*|"
                r"тәжірибесіз|лайк\s+басу\w*|"
                r"күніне\s+\d[\d ]{0,8}(%|мың\s+)?(теңге|тг|₸|\$|доллар)?\s*(табыс|таб[аы]\w*))",
            ),
            "en": (
                r"\b(work\s+from\s+home|remote\s+job|earn\s+(up\s+to\s+)?\$?\d+|"
                r"no\s+experience\s+(needed|required)|paid\s+(to\s+)?(like|review)|"
                r"part[- ]time\s+job)\b",
            ),
        },
    ),
    Rule(
        "FAKE_SCHOLARSHIP",
        "fake_scholarship",
        0.15,
        ("T1566",),
        {
            # A grant or admission alone is ordinary news. The tactic is a fee, a deposit,
            # card details or a link to "secure" the place.
            "ru": (
                B + r"(грант\w*|стипенди\w*|болашак|обучени\w*\s+за\s+рубеж\w*|"
                r"зачислени\w+\s+(в|на)\s+(университет|вуз|программ)\w*)\W+(\w+\W+){0,12}?"
                r"(оплат\w*|взнос\w*|комисси\w*|сбор\w*|перевед\w*|переведит\w*|"
                r"данные\s+карт\w*|номер\s+карт\w*|перейдит\w*|по\s+ссылке)",
            ),
            "kk": (
                B + r"(грант\w*|шәкіртақы\w*|болашақ|оқуға\s+түс\w*|шетелде\s+оқу\w*)\W+"
                r"(\w+\W+){0,12}?(төле\w*|жарна\w*|комиссия\w*|алым\w*|аудар\w*|"
                r"карта\w*\s+дерек\w*|сілтеме\w*)",
            ),
            "en": (
                r"\b(scholarship|grant|fully\s+funded|tuition\s+waiver|admission\s+offer|"
                r"study\s+abroad)\W+(\w+\W+){0,12}?(fee|deposit|pay|payment|card\s+details|"
                r"click|link)\b",
            ),
        },
    ),
    Rule(
        "ATTACHMENT_LURE",
        "malicious_attachment",
        0.4,
        ("T1204.002", "T1566.001"),
        {
            "ru": (
                B + r"(скачайт\w*|установит\w*|загрузит\w*)\s+(\w+\s+){0,3}"
                r"(вложени\w*|файл\w*|приложени\w*|программ\w*|apk)",
                B + r"откройт\w*\s+(\w+\s+){0,2}(вложени\w*|файл\w*)",
            ),
            "kk": (
                B + r"(файл\w*|қосымша\w*|бағдарлама\w*)\s+(\w+\s+){0,2}"
                r"(ашыңыз|жүктеп|орнатыңыз|жүктеңіз)",
            ),
            "en": (
                r"\b(download|install)\s+(\w+\s+){0,3}(attachment|file|app|apk|application)\b",
                r"\benable\s+(\w+\s+){0,2}(macros?|content|editing)\b",
                r"\bopen\s+(\w+\s+){0,2}(attachment|file)\b",
            ),
            "any": (r"(?<![\w-])[\w-]++\.(apk|exe|scr|msi|bat|vbs|js|lnk|iso|hta|xlsm|docm)\b",),
        },
    ),
    Rule(
        "REMOTE_ACCESS_TOOL",
        "social_engineering",
        0.55,
        ("T1219",),
        {
            "any": (r"\b(anydesk|teamviewer|rustdesk|quicksupport|ammyy)\b",),
            "ru": (B + r"(удал[её]нн\w+\s+доступ\w*|демонстраци\w+\s+экран\w*)",),
            "kk": (B + r"(экранды\s+көрсет\w*|қашықтан\s+қол\s+жеткіз\w*)",),
            "en": (r"\b(remote\s+access|screen\s+shar\w+)\b",),
        },
    ),
    Rule(
        "LINK_CALL_TO_ACTION",
        "phishing",
        0.2,
        ("T1566.002",),
        {
            "ru": (
                B + r"(перейдит\w*|нажмит\w*|пройдит\w*)\s+(\w+\s+){0,2}(по\s+)?ссылк\w*",
                B + r"по\s+ссылке",
            ),
            "kk": (
                B + r"(сілтеме\w*)\s+(\w+\s+){0,2}(өтіңіз|басыңыз|арқылы)",
                B + r"сілтеме\s+арқылы",
            ),
            "en": (r"\b(click|tap|follow|visit)\s+(\w+\s+){0,2}(link|here|below|button)\b",),
        },
    ),
)

# Protective advice ("never share this code") is typical of legitimate OTP and bank
# messages and of awareness campaigns. It is a feature for the model, and it is
# excluded from the tactic score in the pipeline. Scammers can copy it too, so it
# never lowers a URL or threat-intelligence finding.
PROTECTIVE_RULES: tuple[Rule, ...] = (
    Rule(
        "PROTECTIVE_ADVICE",
        "protective",
        0.5,
        (),
        {
            "ru": (
                B + r"никому\s+не\s+сообщайте\s+(этот\s+)?код\w*",
                B + r"(банк\w*|сотрудник\w*)\s+(\w+\s+){0,2}никогда\s+не\s+(просит|запрашива)\w*",
                B + r"мошенник\w*\s+(звонят|пишут|представляются)",
            ),
            "kk": (
                B + r"(бұл\s+)?кодты\s+ешкімге",
                B + r"ешқашан\s+(\w+\s+){0,2}(сұрамайды|сұратпайды)",
                B + r"алаяқтар\s+(\w+\s+){0,4}(қоңырау|хабарлас|жаз)\w*",
            ),
            "en": (
                r"\b(do\s+not|don'?t|never)\s+share\s+(this|the|your)\s+code\b",
                r"\b(we|bank|staff)\s+(will\s+)?never\s+ask\b",
                r"\bscammers\s+(may\s+)?(call|pose|pretend)\b",
            ),
        },
    ),
)

_COMPILED: tuple[tuple[Rule, str, re.Pattern[str]], ...] = tuple(
    (rule, lang, re.compile(p, re.IGNORECASE | re.UNICODE))
    for rule in RULES + PROTECTIVE_RULES
    for lang, pats in rule.patterns.items()
    for p in pats
)


def match_rules(text: str, max_hits_per_rule: int = 3) -> list[RuleHit]:
    hits: list[RuleHit] = []
    per_rule: dict[str, int] = {}
    for rule, lang, pattern in _COMPILED:
        for m in pattern.finditer(text):
            if per_rule.get(rule.id, 0) >= max_hits_per_rule:
                break
            per_rule[rule.id] = per_rule.get(rule.id, 0) + 1
            start, end = m.span()
            hits.append(
                RuleHit(
                    rule.id,
                    rule.category,
                    rule.weight,
                    rule.attack,
                    lang,
                    (start, end),
                    text[start:end][:120],
                )
            )
    hits.sort(key=lambda h: h.span)
    return hits
