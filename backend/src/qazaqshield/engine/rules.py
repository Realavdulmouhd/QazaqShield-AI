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
T1684.001 Social Engineering: Impersonation (it replaced T1656 in 2026).
"""

from __future__ import annotations

import re
from bisect import bisect_right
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
# "if you dont send the code" is a threat, so a negator after "if you" negates nothing.
NOT_EN = (
    r"(?:(?<=\bif\syou\sdont\s)|(?<=\bif\su\sdont\s)|(?<=\bif\syou\sdon't\s)|(?<=\bif\su\sdon't\s)"
    r"|(?<=\bif\syou\sdo\snot\s)|(?<!not\s)(?<!never\s)(?<!n't\s)(?<!dont\s))"
)
# "Банк никогда не попросит назвать его" describes what the bank does not do. The
# pronoun patterns below skip any stretch that holds such a phrase.
_RU_NEVER = r"(?:(?!никогда|не\s+(?:\w+\s+)?прос|не\s+попрос|просьб)[^\n])"
_EN_NEVER = r"(?:(?!never|won't|will\s+not|not\s+ask|n't\s+ask)[^\n])"

RULES: tuple[Rule, ...] = (
    Rule(
        "ASK_OTP_CODE",
        "credential_harvesting",
        0.55,
        ("T1598",),
        {
            "ru": (
                NOT_RU
                + B
                + r"(назов\w*|назва\w*|сообщ\w*|продиктуй\w*|продиктова\w*|отправ\w*|скаж\w*|"
                # "Пришли" is also "came" ("коды пришли"), so only the imperative before
                # an addressee or the code itself counts.
                r"скинь\w*|кинь\w*|киньте|пришлите|пришли(?=\s+(мне|нам|код|смс|sms))|дай|дайте)\s+"
                r"(\w+\s+){0,3}(код\w*|пароль\w*|cvv|cvc|пин)",
                B + r"(какой|какие)\s+код\w*\s+(пришел|пришёл|пришли)",
                # "Dictate the digits from the message": the code without the word "code".
                NOT_RU + B + r"(назов\w*|сообщ\w*|продиктуй\w*|отправ\w*|скаж\w*|пошл\w*|"
                r"пришл\w*|перешл\w*|скинь\w*)\s+(\w+\s+){0,2}(цифр\w*|числ\w*)\s+(из|с|в)\s+"
                r"(смс|sms|сообщени\w*)",
                # "продиктуй 6 цифр, что пришли": a count of digits is a one-time code.
                NOT_RU + B + r"(назов\w*|сообщ\w*|продиктуй\w*|отправ\w*|скаж\w*|пришлите|"
                r"скинь\w*|кинь\w*|дай|дайте)\s+(\w+\s+){0,2}(\d|четыре|пять|шесть)\s*"
                r"(цифр\w*|числ\w*)",
                # "Ваш код: 5512. ... Продиктуйте его оператору": the code asked for by pronoun.
                B + r"код\w{0,6}+" + _RU_NEVER + r"{0,80}?" + NOT_RU + B + r"(назов\w*|назва\w*|"
                r"сообщ\w*|продикту\w*|продиктова\w*|отправ\w*|скаж\w*|пришл\w*|перешл\w*|скинь\w*)\s+"
                r"(\w+\s+)?(его|их)\b",
                # "...вы его ему продиктуете", "его нужно будет назвать": pronoun first.
                B
                + r"код\w{0,6}+"
                + _RU_NEVER
                + r"{0,80}?"
                + B
                + r"(его|их)\s+(\w+\s+){0,3}"
                + NOT_RU
                + r"(назов\w*|назва\w*|продикт\w*|сообщ\w*|скаж\w*)",
                # "никому не сообщайте его, кроме оператора" names who must be told.
                B + r"никому\s+не\s+(сообща|говор|переда|назыв|показыва|отправля)\w{0,6}+\s+"
                r"[^.!?\n]{0,80}?(кроме|помимо|лишь|за\s+исключением)\s+",
            ),
            "kk": (
                B + r"(код\w*+|құпия\s+сөз\w*+)\s*(\w++\s+){0,2}(айт(?!па|пау)\w*|"
                r"жібер(?!ме)\w*|хабарла(?!ма)\w*)",
                # "Жіберші смс кодты": the imperative first. Only imperative forms, since
                # "жіберілген код" opens every genuine code notice.
                B + r"(айтыңыз\w*|айтшы|айт|жіберіңіз\w*|жіберші|жібер)\s+(\w+\s+){0,2}"
                r"(смс[\w-]{0,6}+\s+|sms[\w-]{0,6}+\s+)?код\w*",
                B + r"(\d|төрт|бес|алты)\s*(таңбалы\s+)?(сан\w*|цифр\w*)\s+(\w+\s+)?"
                r"(айт(?!па|пау)\w*|жібер(?!ме)\w*|жаз(?!ба|бау)\w*)",
                B + r"(смс|sms|хабарлама)[\w-]{0,24}+\s+(\w+\s+)?(сан\w*|цифр\w*)\s+(\w+\s+){0,2}"
                r"(айт(?!па|пау)\w*|жібер(?!ме)\w*|жаз(?!ба|бау)\w*)",
                B + r"код\w{0,8}+[^\n]{0,80}?" + B + r"(оны|соны|бұны)\s+(\w+\s+)?"
                r"(айт(?!па|пау)\w*|жібер(?!ме)\w*|хабарла(?!ма)\w*)",
                B
                + r"код\w{0,8}+[^\n]{0,80}?"
                + B
                + r"(?!өзіңізден|сізден|өзіңнен|сенен|өздеріңізден)\w+\s+"
                r"(басқа|өзге)\s+ешкімге\s+(айтпа|берме|жіберме|көрсетпе)",
            ),
            "en": (
                NOT_EN + r"\b(send|tell|share|give)\s+(us\s+|me\s+|(the\s+|our\s+)?"
                r"(operator|agent|caller|manager|specialist|employee|officer)\s+)?"
                r"(the\s+|your\s+|ur\s+|this\s+)?(\w+\s+)?(code|otp|pin|cvv|password)\b",
                NOT_EN + r"\bread\s+(me|us)\s+(the\s+|your\s+|that\s+)?"
                r"(sms\s+|verification\s+|confirmation\s+|security\s+|one[- ]time\s+|bank\s+)?"
                r"(code|otp|pin|password)\b(?!\s+of\b)(?=.{0,40}\b(sms|text|message|bank|card)\b)",
                NOT_EN + r"\b(read|tell|send|give)\s+(me\s+|us\s+)?(the\s+)?(digits|numbers)\s+"
                r"(from|in)\s+(the\s+|that\s+|this\s+)?(sms|text|message)\b",
                # "read me the 6 digits you got": a count of digits, or a code the reader
                # has just received, is a one-time code whatever it is called.
                NOT_EN + r"\b(read|tell|send|give)\s+(me|us)\s+(the\s+|those\s+)?"
                r"(\d|four|five|six)[\s-]*digits?\b",
                NOT_EN + r"\b(read|tell|send|give)\s+(me|us)\s+(the\s+)?(code|digits|numbers)\s+"
                r"(you|u)\s+(just\s+)?(got|received|get)\b",
                # "whats the code they just texted u": asked as a question, no imperative.
                r"\bwhat'?s\s+(the|ur|your|that)\s+(\w+\s+)?(code|otp|pin|digits)\b"
                r"(?=.{0,30}?\b(sent|texted|got|received|sms|text)\b)",
                r"\bcode\b"
                + _EN_NEVER
                + r"{0,80}?"
                + NOT_EN
                + r"\b(read|tell|send|give|text)\s+(it|them)\s+"
                r"(to\s+)?(me|us|the\s+\w+|our\s+\w+)\b",
                r"\b(don'?t|do\s+not|never)\s+(share|tell|give|send)\s+(it|this|the\s+code|ur\s+code|"
                r"your\s+code)\s+(to|with)\s+anyone,?\s+(except|but|other\s+than|apart\s+from|besides)\b"
                r"(?!\s+(to\s+)?(enter|type|use|input)\b)",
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
                B
                + r"(код\w*|цифр\w*|числ\w*)\s+(\w+\s+)?(с\s+обратной\s+стороны|на\s+оборот\w*|сзади)",
            ),
            "kk": (
                B + r"карта\s*(\w+\s+){0,1}(нөмір\w*|деректер\w*|мәлімет\w*)",
                B + r"(cvv|cvc)",
                B + r"(артындағы|артқы\s+жағындағы)\s+(\w+\s+)?(сан\w*|цифр\w*|код\w*)",
            ),
            "en": (
                r"\b(card\s+number|cvv|cvc|expiry\s+date|card\s+details)\b",
                r"\b(code|digits|numbers)\s+on\s+the\s+back\b",
            ),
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
                + r"(никому\s+не\s+(говорит|сообща|рассказыва)\w*+(?!\s+(этот\s+|эти\s+|данный\s+|данные\s+)?(код|пароль|данные))|не\s+сообщайте\s+"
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
        ("T1684.001",),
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
        ("T1684.001",),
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
        ("T1684.001",),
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
        ("T1684.001",),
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
        ("T1684.001",),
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
def _sentence_without(forbidden: str, core: str) -> str:
    """One whole sentence that contains `core` and none of the `forbidden` words."""
    free = r"(?:(?!" + forbidden + r")[^.!?\n])"
    return r"(?:^|(?<=[.!?\n]))" + free + r"{0,160}?" + B + core + free + r"{0,120}(?=[.!?\n]|$)"


# Warnings cancel no tactic match and get no wider span than this. Five security
# reviews broke every design that let a warning cancel one, or that matched whole
# warning clauses as advice: a request can always be phrased where a word list does
# not look, and a broad "advice" feature lowers the model's score for any message that
# opens with "Мошенники ...".
PROTECTIVE_RULES: tuple[Rule, ...] = (
    Rule(
        "PROTECTIVE_ADVICE",
        "protective",
        0.5,
        (),
        {
            "ru": (
                B + r"никому\s+не\s+сообщайте\s+(этот\s+)?код\w{0,6}+",
                B + r"(банк\w{0,12}+|сотрудник\w{0,12}+)\s+(\w+\s+){0,2}никогда\s+не\s+"
                r"(просит|запрашива)\w{0,6}+",
                B + r"мошенник\w{0,12}+\s+(звонят|пишут|представляются)",
            ),
            "kk": (
                B + r"(бұл\s+)?кодты\s+ешкімге",
                # "Растау кодыңыз: 5512. Оны ешкімге айтпаңыз." The "it" refers back to the
                # code value just given; without a value before it, secrecy still counts.
                r"(?:(?<=\d[.!?]\s)|(?<=\d[.!?]\s\s)|(?<=\d[.!?]))(оны|бұны)\s+ешкімге",
                B + r"ешқашан\s+(\w+\s+){0,2}(сұрамайды|сұратпайды)",
                B + r"алаяқтар\s+(\w+\s+){0,4}(қоңырау|хабарлас|жаз)\w{0,8}+",
            ),
            "en": (
                r"\b(do\s+not|don'?t|never)\s+share\s+(this|the|your)\s+code\b",
                r"\b(we|bank|staff)\s+(will\s+)?never\s+ask\b",
                r"\bscammers\s+(may\s+)?(call|pose|pretend)\b",
            ),
        },
    ),
    Rule(
        "PEER_REPAYMENT",
        "protective",
        0.5,
        (),
        {
            # The whole sentence, and only when it asks for nothing beyond a card number. A
            # code, the digits from an SMS, the CVV or the back of the card next to "I'll pay
            # you back" is still a request. This span shields ASK_CARD_DETAILS only.
            "ru": (
                _sentence_without(
                    r"код|cvv|cvc|срок\w*\s+(карт|действ)|пароль|пин(?!т)|цифр|смс|sms|оборот|сообщени|фото|сторон|данн|реквизит|сзади|числ|месяц\w*\s+и\s+год"
                    r"|мм|гг|скрин|снимок|действ|дат\w*\s+оконча|оконча\w*\s+(срок|действ)|обе\s|объявлен|товар|olx|куп|покуп|доставк|продаж"
                    r"|ссылк|сайт|http|введ|вбей|заполн|форм",
                    r"(верну|отдам|переведу|скину|перекину|отправлю|закину)\b",
                ),
            ),
            "kk": (
                _sentence_without(
                    r"код|cvv|cvc|карта\w*\s+мерзім|мерзім\w*\s+(\w+\s+)?(жаз|айт|жібер|қандай)|құпия|сан|цифр|смс|sms|артқы|фото|жағ|деректер|ай\w*\s+(мен|және)\s+жыл"
                    r"|пин|пароль|сурет|мәлімет|жарамды|скрин|мм|хабарландыру|тауар|olx|сатып|жеткіз"
                    r"|сілтеме|сайт|http|енгіз|толтыр",
                    r"(қайтарамын|аударамын|саламын|жіберемін|қайтарып\s+беремін)\b",
                ),
            ),
            "en": (
                _sentence_without(
                    r"code|cvv|cvc|expiry|pin\b|password|digit|sms|text|on\s+the\s+back|photo|picture|sides|details|behind|month\s+and\s+year"
                    r"|\bexp\b|expir|valid|pic|screenshot\s+of\s+(the\s+|your\s+|ur\s+)?card|back\s+of|mm|yy|security|olx|listing|buy|item|delivery|order"
                    r"|link|site|http|enter|form|fill",
                    r"\b(pay\s+(you|u)\s+back|i\s+owe\s+(you|u)|(i'?ll|ill|i\s+will|i\s+can|so\s+i\s+can"
                    r"|let\s+me)\s+(\w+\s+){0,2}(pay|send|transfer|wire|return|give)\s+(you|u)\b)",
                ),
            ),
        },
    ),
)

# A protective rule's own span cancels only the tactic rules listed here, and only a
# match wholly inside it: a code notice's "оны ешкімге айтпаңыз" is not a secrecy
# request, and a friend paying back may ask for a card number.
SHIELDS: dict[str, frozenset[str]] = {
    "PEER_REPAYMENT": frozenset({"ASK_CARD_DETAILS"}),
}
_SECRECY_ONLY = frozenset({"SECRECY_REQUEST"})
# A card number alone lets someone send money; with the CVV, the expiry, the digits on
# the back, a PIN, a password or the code the bank sends it lets them spend it. When any
# of those appears anywhere in the message, no repayment sentence shields the request.
# Word edges keep "пинту", "кодинг" and "code camp" from counting, and a confirmation
# that the money arrived does not count.
_CARD_SECRET = re.compile(
    r"\bcvv\b|\bcvc\b|\bpin\b|\bпин(-?код\w*)?\b|"
    r"\bкод(а|ом|у|ы|ов|е|ты|ын|ыңыз|ыңды|тар\w*)?\b|\bcodes?\b(?!\s+(camp|of\s+conduct|review))|"
    r"парол|пароль|құпия|password|passcode|\botp\b|смс|\bsms\b|цифр|digit|бір\s+реттік|одноразов|one-time|"
    r"срок\w*\s+действ|истека|истеч|действ\w*\s+до|дат\w*\s+оконча|оконча\w*\s+(срок|действ)|месяц\w*\s+и\s+год|мм\s*/\s*гг|"
    r"карта\w*\s+мерзім|мерзім\w*\s+(\w+\s+)?(жаз|айт|жібер|қандай|скин)|жарамдылық\s+мерзім|карта\w*\s+жарамды|бітетін|ай\w*\s+(мен|және)\s+жыл|ай\s*/\s*жыл|"
    r"expir|\bexp\b|valid\s+(thru|until|till)|end\s+date|runs\s+out|month\s+and\s+year|\bmm\s*/\s*yy|"
    r"трёхзначн|трехзначн|(три|3)\s*(последн\w+\s+)?(цифр|числ)|(үш|3)\s*(таңба|сан|цифр)|үшеу|"
    r"\b(three|3)\s+(little\s+|small\s+)?numbers|read\s+me\s+the\s+(text|message)|3-digit|three-digit|"
    r"обратн\w*\s+сторон|оборот|обратк|сзади|артында|артқы|on\s+the\s+back|back\s+of\s+(the|your|ur)\s+card|"
    r"numbers\s+behind|behind\s+(it|the\s+card)|"
    r"\bсрок\w*\s+(карт|действ|на\s+карт)|карт\w*\s+срок|\bдат\w*\s+(на\s+)?карт|карт\w*\s+дат|"
    r"\bсрок\w*\s+(\w+\s+)?(напиш|скаж|скин|пиш|какой|укаж|тоже|дай)|"
    r"(напиш|скаж|скин|пиш|какой|укаж|и|ещё|еще|дай)\s+(\w+\s+)?срок\w*\s*[.!?,]|"
    r"до\s+какого\s+(числа|месяца|года|она|действ)|пришл\w*\s+(тебе\s+)?на\s+телефон|данн\w*\s+для\s+входа|фото\w*\s+(карт|обе)|карт\w*\s+(с\s+)?фото|обе\w*\s+сторон|сторон\w*\s+карт|"
    r"сообщени\w*\s+(из|от|с)\s+банк|банк\w*\s+(при|от)шл\w*\s+(тебе\s+)?сообщени\w*[^.!?]{0,30}(перешли|скинь|скажи)|перешли\s+(мне|его\s+мне|её\s+мне|ее\s+мне)\b(?=\s*([.!?,]|$|(\w+\s+)?(смс|sms|сообщени|уведомлен|пуш|push|код)|(это|что)\s*([.!?,]|$|(придёт|придет|пришло))))|перешли\s*([.!?]|$)|логин|скрин\w*\s+карт|(скинь|пришли|отправь)\s+(мне\s+)?скрин\w*\s+(из\s+)?(банк|приложен|каспи)|карт\w*\s+скрин|скан\w*\s+карт|"
    r"кодов\w*\s+слов|секретн|месяц\w*\s*/\s*год|"
    r"келген\s+(хабар|сан|код)|дейін\s+жарам?(ды|айды)|қай\s+айға|карта\w*\s+сурет|сурет\w*\s+карт|екі\s+жағ|артқы\s+жағ|"
    r"\bпин(ін|ді|іңді|ің|а|у|ом)\b|"
    r"security\s+(number|code)|(verification|confirmation)\s+(number|code)|date\s+on\s+(the\s+)?(card|front)|(numbers?|code|pin)\b.{0,20}\batm\b|month\s*/\s*year|"
    r"\bbank\b.{0,30}\b(text|message)|(text|message|sms)\s+from\s+(the\s+|your\s+|ur\s+)?bank|\bforward\s+it|\blogin|screenshot\s+of\s+(the\s+|your\s+|ur\s+)?card|send\s+me\s+(a\s+)?screenshot(?!\s+of\s+(the\s+|my\s+)?transfer)|"
    r"(photo|picture|\bpic)s?\s+of\s+(the\s+|your\s+|ur\s+)?card|both\s+sides|date\s+on\s+it\b(?!\s+today)|what\s+it\s+(shows|says)|what\s+the\s+(message|text)\s+says|до\s+какого\s*\?|"
    r"(хабарлама\w*|уведомлен\w*|notification|пуш|push|сообщени\w*|\bmessage|\btext)[^.!?]{0,50}"
    r"(\bмне\b|маған|скаж|продикт|диктуй|скинь\b|перешли\b|пришли\s+(мне|его|её|ее)|что\s+там|айтып\s+бер|айтшы|оқып\s+бер|оқышы|не\s+(келд|келген|жазыл)|санды|ішіндегі|"
    r"жібер(ші|іңіз)?\b|tell\s+me|(?<!\bi\s)(?<!\bi'll\s)(?<!\bwhen\si\s)\bsend\s+(me|it\s+to\s+me)|\bread\b(\s+\w+){0,2}\s+(to\s+)?me|\bforward\b|what'?s\s+in|what\s+it\s+(says|shows))|"
    r"подтверд\w*\s+(?:(?!что|чт|когда|как|пришл|дошл|поступ)\w+\s+){0,3}(в\s+|через\s+)?(каспи|kaspi|приложен|банк|запрос|операци|вход|пуш|push)|"
    r"(запрос(?!\s+в\s+друз)|уведомлен\w*|хабарлама\w*|пуш|push|(?<!friend\s)(?<!follow\s)request|notification|(?<!достық\s)сұрау)[^.!?]{0,40}(подтверди(те)?\b|раста(шы|ңыз)?\b|(?<!'ll\s)(?<!will\s)confirm\b|(?<!'ll\s)(?<!will\s)approve\b(?!d)|нажм|\bбас(шы|ыңыз(шы)?)?\b|қабылда(шы|ңыз|ңызшы)?\b|қабылдай\s+сал|accept\b|\bжми\b|тапни|кликни|одобри(те)?\b|растап\s+(жібер|қой|бер)|басып\s+(жібер|қой))|"
    r"(каспи|kaspi|банк|қосымша|қолданба)\w*(?:(?!түскен|келген)[^.!?]){0,30}\bраста|растау\s+батырма|(каспи|kaspi|приложен|банк)\w*[^.!?]{0,30}подтверд|нажм\w*\s+\W?(подтверд|принят)|(?:^|[.!?,;]\s*|\b(?:just|pls|please|also|then|and)\s+)(forward|read(\s+out)?|send(\s+over)?|accept|show|screenshot)\s+(me\s+)?(the|this|that)\s+((?!friend)\w+\s+)?(notification|push|message|text|request)\b(?!\s+to\s+(?!me\b)\w+)(?!\s+(from\s+(yesterday|earlier|before|me)|above|i\s+sent|in\s+the\s+(group|chat)))|accept\s+it\s+in\s+(kaspi|the\s+app|your\s+app|the\s+bank)|(скажи|продиктуй|диктуй|прочитай\s+мне|прочитай\s+что|покажи)\s+(мне\s+)?((?!мо[её]|мои)\w+\s+){0,3}(в\s+)?(уведомлен|сообщени|пуш|push|смс)(?!\w*\s+(выше|в\s+(общем\s+)?чат))|(прими|принять|қабылда)\w*\s+(мне\s+|маған\s+)?(\w+\s+)?(уведомлен|пуш|push|запрос|сұрау|хабарлама)(?!\w*\s+в\s+друз)|(?<!достық\s)(?<!дос\s)сұрау\w*\s+(қабылда(шы|ңыз|ңызшы)?\b|қабылдай\s+сал|прими\b)|одобри(те)?\s+(\w+\s+){0,2}(запрос|в\s+каспи|в\s+приложен|операц)|хабар(?!\w*м(ды|ді|ызды)\b)\w*\s+(маған\s+)?(оқы(шы|ңыз|ңызшы)?|оқып\s+бер\w*|көрсет(ші|іңіз|іңізші)?)\b|скинь\s+(мне\s+)?(уведомлен|пуш|push)|подтвержд\w*\s+(из|с|от)\s+(push|пуш|уведомлен|банк|каспи|приложен)|(tap|hit|press|click)\s+(approve|confirm|yes|ok)\b|send\s+me\s+the\s+(text|message|code)|(запрос(?!\s+в\s+друз)|оповещ\w*|окошк\w*|prompt|pop-?up)[^.!?]{0,40}(прими(те)?\b|нажм|\bжми\b|тапни|tap|hit|press|подтверди(те)?\b|(?<!'ll\s)(?<!will\s)confirm\b|(?<!'ll\s)(?<!will\s)approve\b(?!d)|\byes\b|\bда\b)|на\s+телефон\s+пришл|(придёт|придет|пришло)[^.!?]{0,20}(скинь|скажи|продиктуй)|pops?\s+up[^.!?]{0,30}tell\s+me|(?<!'ll\s)(?<!will\s)\bapprove\s+(it|the\s+(request|login|payment))\b|approve\w*\s+(\w+\s+){0,3}(in|on)\s+(the\s+|your\s+|ur\s+)?(app|bank|kaspi)|"
    r"confirm\w*\s+(?:(?!arriv|land|came|got|received|when|once)\w+\s+){0,3}(in|on|through)\s+(the\s+|your\s+|ur\s+)?(app|bank|kaspi)|"
    r"confirm\s+(the\s+|that\s+)?(request|login|operation|payment\s+request)",
    re.IGNORECASE,
)


_AFTER_CODE = r"(?:(?<=\d[.!?]\s)|(?<=\d[.!?]\s\s)|(?<=\d[.!?]))"
_RU_NOTICE_VERB = r"никому\s+не\s+(сообщайте|говорите|передавайте|называйте|показывайте)\s+"
# A notice ends at "don't tell anyone". When the message also names a caller, an
# exception or someone to dictate to, it is a script and no notice shield applies.
_FOLLOW_UP = re.compile(
    r"позвон|перезвон|оператор|специалист|менеджер|продикт|назов|назва|скаж|"
    r"(?<!\w)(мне|только|лишь|разве|кроме|помимо|исключени|маған|тек|маман|қоңырау)(?!\w)|"
    r"\b(call|operator|agent|specialist|except|only|me|us)\b",
    re.IGNORECASE,
)
_CODE_NOTICES: tuple[tuple[re.Pattern[str], frozenset[str]], ...] = tuple(
    (re.compile(p, re.IGNORECASE), only)
    for p, only in (
        (
            B + r"(бұл\s+)?кодты\s+((өзіңізден|сізден)\s+басқа\s+)?ешкімге(\s+\w+){0,3}",
            _SECRECY_ONLY,
        ),
        (_AFTER_CODE + r"(оны|бұны)\s+ешкімге\s+\w+", _SECRECY_ONLY),
        # "Ваш код: 5512. Никому не сообщайте его." The "его" is the code value just given.
        (_AFTER_CODE + _RU_NOTICE_VERB + r"его\b", _SECRECY_ONLY),
        (
            _AFTER_CODE + r"(don'?t|do\s+not|never)\s+(tell|share\s+it\s+with)\s+anyone\b",
            _SECRECY_ONLY,
        ),
        # "...этот код, даже сотрудникам банка": the bank staff are named as people not to
        # tell, which is the opposite of someone claiming to be them.
        (
            B + _RU_NOTICE_VERB + r"((этот\s+|данный\s+)?код\w{0,4}+|его),?\s+даже\s+"
            r"сотрудник\w{0,6}+\s+банк\w{0,4}+",
            frozenset({"AUTHORITY_IMPERSONATION", "SECRECY_REQUEST"}),
        ),
        (
            B
            + r"не\s+(сообщайте|говорите|передавайте|называйте|показывайте)\s+((этот\s+)?код|его)\s+"
            r"никому,?\s+даже\s+сотрудник\w{0,6}+\s+банк\w{0,4}+",
            frozenset({"AUTHORITY_IMPERSONATION", "SECRECY_REQUEST"}),
        ),
    )
)

_COMPILED: tuple[tuple[Rule, str, re.Pattern[str]], ...] = tuple(
    (rule, lang, re.compile(p, re.IGNORECASE | re.UNICODE))
    for rule in RULES + PROTECTIVE_RULES
    for lang, pats in rule.patterns.items()
    for p in pats
)


def match_rules(text: str, max_hits_per_rule: int = 3) -> list[RuleHit]:
    def hit(rule: Rule, lang: str, m: re.Match[str]) -> RuleHit:
        start, end = m.span()
        return RuleHit(
            rule.id,
            rule.category,
            rule.weight,
            rule.attack,
            lang,
            (start, end),
            text[start:end][:120],
        )

    hits: list[RuleHit] = []
    per_rule: dict[str, int] = {}
    shields: list[tuple[int, int, frozenset[str]]] = []
    card_secret = _CARD_SECRET.search(text) is not None
    for rule, lang, pattern in _COMPILED:
        if rule.category != "protective" or (rule.id == "PEER_REPAYMENT" and card_secret):
            continue
        for m in pattern.finditer(text):
            if rule.id in SHIELDS:
                shields.append((m.start(), m.end(), SHIELDS[rule.id]))
            if per_rule.get(rule.id, 0) < max_hits_per_rule:
                per_rule[rule.id] = per_rule.get(rule.id, 0) + 1
                hits.append(hit(rule, lang, m))
    notices = [
        (m.start(), m.end(), only)
        for pattern, only in _CODE_NOTICES
        for m in pattern.finditer(text)
    ]
    if notices:
        rest, last = [], 0
        for a, b, _ in sorted(notices):
            rest.append(text[last:a])
            last = max(last, b)
        rest.append(text[last:])
        if not _FOLLOW_UP.search(" ".join(rest)):
            shields.extend(notices)

    # A shield cancels a match only when one span holds all of it, so a request that
    # starts before the span or runs past it still counts. Per tactic rule: the spans
    # that may cancel it, sorted by start, with the running maximum of their ends, so
    # each match is checked with one binary search.
    index: dict[str, tuple[list[int], list[int]]] = {}

    def shielded(rule_id: str, start: int, end: int) -> bool:
        if rule_id not in index:
            spans = sorted((a, b) for a, b, only in shields if rule_id in only)
            reach: list[int] = []
            for _, b in spans:
                reach.append(max(b, reach[-1]) if reach else b)
            index[rule_id] = ([a for a, _ in spans], reach)
        starts, reach = index[rule_id]
        k = bisect_right(starts, start)
        return k > 0 and reach[k - 1] >= end

    for rule, lang, pattern in _COMPILED:
        if rule.category == "protective":
            continue
        for m in pattern.finditer(text):
            if per_rule.get(rule.id, 0) >= max_hits_per_rule:
                break
            # The cap counts only hits that survive, so shielded matches cannot use it up.
            if shielded(rule.id, *m.span()):
                continue
            per_rule[rule.id] = per_rule.get(rule.id, 0) + 1
            hits.append(hit(rule, lang, m))
    hits.sort(key=lambda h: h.span)
    return hits
