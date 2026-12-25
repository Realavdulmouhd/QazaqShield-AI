"""User-facing strings for assessments, in Kazakh, Russian and English.

Kept in one place so the API and the web client show the same wording. Indicator
codes stay stable; only their text is translated.
"""

from __future__ import annotations

from typing import Literal

Locale = Literal["kk", "ru", "en"]

INDICATORS: dict[str, dict[Locale, str]] = {
    "ASK_OTP_CODE": {
        "en": "Asks you to share a one-time code or PIN",
        "ru": "Просит сообщить одноразовый код или PIN",
        "kk": "Бір реттік кодты немесе PIN-ді айтуды сұрайды",
    },
    "ASK_CARD_DETAILS": {
        "en": "Asks for card number, CVV or expiry date",
        "ru": "Запрашивает номер карты, CVV или срок действия",
        "kk": "Карта нөмірін, CVV немесе жарамдылық мерзімін сұрайды",
    },
    "ASK_LOGIN": {
        "en": "Asks you to log in or confirm account details",
        "ru": "Просит войти или подтвердить данные аккаунта",
        "kk": "Аккаунтқа кіруді немесе деректерді растауды сұрайды",
    },
    "URGENCY_OR_THREAT": {
        "en": "Creates urgency or threatens blocking",
        "ru": "Торопит или угрожает блокировкой",
        "kk": "Асықтырады немесе бұғаттаумен қорқытады",
    },
    "SECRECY_REQUEST": {
        "en": "Asks you to keep the conversation secret",
        "ru": "Просит никому не рассказывать",
        "kk": "Ешкімге айтпауды сұрайды",
    },
    "AUTHORITY_IMPERSONATION": {
        "en": "Claims to be a bank, police or a regulator",
        "ru": "Представляется банком, полицией или госорганом",
        "kk": "Өзін банк, полиция немесе мемлекеттік орган ретінде таныстырады",
    },
    "SAFE_ACCOUNT_TRANSFER": {
        "en": "Asks you to move money to a 'safe account'",
        "ru": 'Просит перевести деньги на "безопасный счёт"',
        "kk": 'Ақшаны "қауіпсіз шотқа" аударуды сұрайды',
    },
    "RELATIVE_IN_TROUBLE": {
        "en": "A relative says they are in trouble and asks for money",
        "ru": "Родственник пишет, что попал в беду, и просит денег",
        "kk": "Туысы қиын жағдайға тап болғанын айтып, ақша сұрайды",
    },
    "NEW_NUMBER": {
        "en": "Someone writes from a 'new number' and asks for money",
        "ru": 'Пишут с "нового номера" и просят перевести деньги',
        "kk": '"Жаңа нөмірден" жазып, ақша аударуды сұрайды',
    },
    "LOAN_CANCEL_CALL": {
        "en": "Claims a loan was taken in your name and asks you to call to cancel it",
        "ru": "Сообщает о кредите на ваше имя и просит позвонить, чтобы его отменить",
        "kk": "Атыңызға несие рәсімделді деп, оны тоқтату үшін қоңырау шалуды сұрайды",
    },
    "VOTE_REQUEST": {
        "en": "Asks you to vote in a contest through a link",
        "ru": "Просит проголосовать в конкурсе по ссылке",
        "kk": "Байқауда сілтеме арқылы дауыс беруді сұрайды",
    },
    "PRIZE_OR_COMPENSATION": {
        "en": "Promises a prize, bonus or compensation",
        "ru": "Обещает приз, бонус или компенсацию",
        "kk": "Сыйлық, бонус немесе өтемақы уәде етеді",
    },
    "ADVANCE_FEE": {
        "en": "Asks for a fee or deposit before you receive money",
        "ru": "Требует комиссию или взнос до получения денег",
        "kk": "Ақша алмас бұрын комиссия немесе жарна сұрайды",
    },
    "INVESTMENT_PROMISE": {
        "en": "Promises guaranteed or unrealistic returns",
        "ru": "Обещает гарантированный или нереальный доход",
        "kk": "Кепілдендірілген немесе шындыққа жанаспайтын табыс уәде етеді",
    },
    "FAKE_JOB_OFFER": {
        "en": "Typical pattern of fake job offers",
        "ru": "Типичные признаки фальшивой вакансии",
        "kk": "Жалған жұмыс ұсынысының белгілері",
    },
    "FAKE_SCHOLARSHIP": {
        "en": "Mentions grants or scholarships (check the official source)",
        "ru": "Упоминает грант или стипендию (проверьте официальный источник)",
        "kk": "Грант не шәкіртақы туралы айтады (ресми дереккөзден тексеріңіз)",
    },
    "ATTACHMENT_LURE": {
        "en": "Pushes you to open or install a file",
        "ru": "Побуждает открыть или установить файл",
        "kk": "Файлды ашуға немесе орнатуға итермелейді",
    },
    "REMOTE_ACCESS_TOOL": {
        "en": "Mentions remote-access or screen-sharing tools",
        "ru": "Упоминает программы удалённого доступа",
        "kk": "Қашықтан қол жеткізу бағдарламаларын атайды",
    },
    "LINK_CALL_TO_ACTION": {
        "en": "Pushes you to follow a link",
        "ru": "Призывает перейти по ссылке",
        "kk": "Сілтемеге өтуге шақырады",
    },
    "PROTECTIVE_ADVICE": {
        "en": "Contains standard safety advice (scammers can copy this too)",
        "ru": "Содержит стандартное предупреждение (мошенники могут его копировать)",
        "kk": "Стандартты ескерту бар (алаяқтар да көшіруі мүмкін)",
    },
    "PEER_REPAYMENT": {
        "en": "Says the sender is paying you back; a card number alone lets them send money, not take it",
        "ru": "Отправитель пишет, что возвращает вам деньги; по одному номеру карты можно перевести деньги, но не списать",
        "kk": "Жіберуші сізге ақша қайтаратынын айтады; карта нөмірі бойынша картаға ақша салуға ғана болады, одан ақша алуға болмайды",
    },
    "OBFUSCATION_ZERO_WIDTH": {
        "en": "Hidden zero-width characters split words",
        "ru": "Скрытые символы нулевой ширины разбивают слова",
        "kk": "Көрінбейтін нөлдік ені бар таңбалар сөздерді бөледі",
    },
    "OBFUSCATION_BIDI": {
        "en": "Text-direction control characters can disguise content",
        "ru": "Управляющие символы направления текста могут маскировать содержимое",
        "kk": "Мәтін бағытын басқаратын таңбалар мазмұнды жасыруы мүмкін",
    },
    "OBFUSCATION_MIXED_SCRIPT": {
        "en": "Words mix Latin and Cyrillic look-alike letters",
        "ru": "Слова смешивают похожие латинские и кириллические буквы",
        "kk": "Сөздерде ұқсас латын және кирилл әріптері араласқан",
    },
    "OBFUSCATION_SPACED_LETTERS": {
        "en": "Words are spelled out with spaces between the letters",
        "ru": "Слова написаны вразрядку, с пробелами между буквами",
        "kk": "Сөздер әріп арасына бос орын қойылып жазылған",
    },
    "OBFUSCATION_COMPAT": {
        "en": "Styled or full-width characters used to evade filters",
        "ru": "Стилизованные или полноширинные символы используются для обхода фильтров",
        "kk": "Сүзгілерді айналып өту үшін стильдендірілген не толық енді таңбалар қолданылған",
    },
    "URL_RISK": {
        "en": "Link has risk signals",
        "ru": "У ссылки есть признаки риска",
        "kk": "Сілтемеде қауіп белгілері бар",
    },
    "THREAT_INTEL_MATCH": {
        "en": "Link or domain is on a threat-intelligence list",
        "ru": "Ссылка или домен есть в базе угроз",
        "kk": "Сілтеме немесе домен қауіп тізімінде бар",
    },
    "MODEL_SIGNAL": {
        "en": "Wording resembles known fraud patterns",
        "ru": "Формулировки похожи на известные мошеннические схемы",
        "kk": "Мәтін белгілі алаяқтық үлгілерге ұқсайды",
    },
}

RECOMMENDATIONS: dict[str, dict[Locale, str]] = {
    "DONT_SHARE_CODES": {
        "en": "Never share SMS codes, PINs, CVV or passwords. Banks and eGov do not ask for them.",
        "ru": "Никому не сообщайте коды из СМС, PIN, CVV и пароли. Банки и eGov их не запрашивают.",
        "kk": "SMS-кодты, PIN, CVV және құпия сөзді ешкімге айтпаңыз. Банк пен eGov оларды сұрамайды.",
    },
    "CALL_OFFICIAL_NUMBER": {
        "en": "Hang up and call the organisation on the number printed on your card or its official site.",
        "ru": "Положите трубку и позвоните в организацию по номеру с карты или с официального сайта.",
        "kk": "Қоңырауды үзіп, ұйымға картадағы немесе ресми сайттағы нөмірмен хабарласыңыз.",
    },
    "DONT_OPEN_LINK": {
        "en": "Do not open the link. Type the official address yourself or use the official app.",
        "ru": "Не открывайте ссылку. Наберите официальный адрес сами или используйте официальное приложение.",
        "kk": "Сілтемені ашпаңыз. Ресми мекенжайды өзіңіз теріңіз немесе ресми қосымшаны қолданыңыз.",
    },
    "DONT_PAY_FEES": {
        "en": "Do not pay fees or deposits to receive a prize, job, grant or refund.",
        "ru": "Не платите комиссии и взносы ради приза, работы, гранта или возврата.",
        "kk": "Сыйлық, жұмыс, грант немесе қайтарым үшін комиссия не жарна төлемеңіз.",
    },
    "DONT_INSTALL": {
        "en": "Do not open or install the file. Ask the sender through another channel.",
        "ru": "Не открывайте и не устанавливайте файл. Уточните у отправителя по другому каналу.",
        "kk": "Файлды ашпаңыз және орнатпаңыз. Жіберушіден басқа арна арқылы сұраңыз.",
    },
    "VERIFY_SCHOLARSHIP": {
        "en": "Check grants and admissions only on the university's or programme's official site.",
        "ru": "Проверяйте гранты и зачисление только на официальном сайте вуза или программы.",
        "kk": "Грант пен оқуға түсуді тек университеттің не бағдарламаның ресми сайтынан тексеріңіз.",
    },
    "CALL_RELATIVE_BACK": {
        "en": "Before sending money, call the relative on the number you already have for them.",
        "ru": "Прежде чем переводить деньги, позвоните родственнику на номер, который у вас уже есть.",
        "kk": "Ақша аудармас бұрын туысыңыздың өзіңізде бұрыннан бар нөміріне қоңырау шалыңыз.",
    },
    "IF_SHARED_CALL_BANK": {
        "en": "If you already shared data or paid, call your bank now to block the card.",
        "ru": "Если вы уже сообщили данные или заплатили, сразу позвоните в банк и заблокируйте карту.",
        "kk": "Деректерді айтып не төлеп қойсаңыз, дереу банкке хабарласып, картаны бұғаттаңыз.",
    },
    "REPORT": {
        "en": "Report the message to your bank and to the platform where you received it.",
        "ru": "Пожалуйтесь на это сообщение в банк и на платформе, где вы его получили.",
        "kk": "Бұл хабарлама туралы банкке және оны алған платформаға шағымданыңыз.",
    },
    "STAY_ALERT": {
        "en": "No strong signs found. Stay careful: a new scam may not match known patterns.",
        "ru": "Явных признаков нет. Будьте внимательны: новая схема может не совпасть с известными.",
        "kk": "Айқын белгілер жоқ. Сақ болыңыз: жаңа алаяқтық белгілі үлгілерге сәйкес келмеуі мүмкін.",
    },
}

LIMITATIONS: dict[str, dict[Locale, str]] = {
    "SYNTHETIC_MODEL": {
        "en": "The text model is trained on synthetic examples only. Treat its score as a hint.",
        "ru": "Текстовая модель обучена только на синтетических примерах. Считайте её оценку подсказкой.",
        "kk": "Мәтіндік модель тек синтетикалық мысалдарда оқытылған. Бағасын бағдар ретінде қабылдаңыз.",
    },
    "NO_ACTIVE_URL_CHECK": {
        "en": "Links were not opened. Redirects and page content were not checked.",
        "ru": "Ссылки не открывались. Перенаправления и содержимое страниц не проверялись.",
        "kk": "Сілтемелер ашылған жоқ. Қайта бағыттаулар мен бет мазмұны тексерілмеді.",
    },
    "NOT_IN_FEEDS_NOT_SAFE": {
        "en": "A link missing from threat lists is not proof that it is safe.",
        "ru": "Отсутствие ссылки в базах угроз не доказывает её безопасность.",
        "kk": "Сілтеменің қауіп тізімінде болмауы оның қауіпсіз екенін дәлелдемейді.",
    },
    "UNSUPPORTED_LANGUAGE": {
        "en": "Language not recognised as Kazakh, Russian or English; the analysis is limited.",
        "ru": "Язык не распознан как казахский, русский или английский; анализ ограничен.",
        "kk": "Тіл қазақ, орыс не ағылшын тілі ретінде танылмады; талдау шектеулі.",
    },
    "SHORT_TEXT": {
        "en": "The message is very short, so there is little evidence either way.",
        "ru": "Сообщение очень короткое, поэтому данных для вывода мало.",
        "kk": "Хабарлама өте қысқа, сондықтан қорытынды үшін дерек аз.",
    },
    "MODEL_UNAVAILABLE": {
        "en": "The text model is unavailable; the result uses rules and link checks only.",
        "ru": "Текстовая модель недоступна; результат основан только на правилах и проверке ссылок.",
        "kk": "Мәтіндік модель қолжетімсіз; нәтиже тек ережелер мен сілтеме тексеруіне негізделген.",
    },
    "CONTEXT_UNKNOWN": {
        "en": "We see only the text. Sender identity and delivery channel were not verified.",
        "ru": "Мы видим только текст. Отправитель и канал доставки не проверялись.",
        "kk": "Біз тек мәтінді көреміз. Жіберуші мен жеткізу арнасы тексерілмеді.",
    },
}

# Link findings, by code. {brand} and {source} come from the finding's args.
FINDINGS: dict[str, dict[Locale, str]] = {
    "URL_PARSE_ERROR": {
        "en": "The link could not be parsed",
        "ru": "Ссылку не удалось разобрать",
        "kk": "Сілтемені талдау мүмкін болмады",
    },
    "OBFUSCATED_IP_HOST": {
        "en": "The address is written as a short, octal or hex number to hide it",
        "ru": "Адрес записан коротким, восьмеричным или шестнадцатеричным числом, чтобы его скрыть",
        "kk": "Мекенжай жасыру үшін қысқа, сегіздік немесе он алтылық сан түрінде жазылған",
    },
    "IP_LITERAL_HOST": {
        "en": "The link uses a raw IP address instead of a name",
        "ru": "Ссылка ведёт на IP-адрес, а не на имя сайта",
        "kk": "Сілтеме сайт атауына емес, IP мекенжайына апарады",
    },
    "NON_PUBLIC_IP": {
        "en": "The address is private or reserved",
        "ru": "Адрес частный или зарезервированный",
        "kk": "Мекенжай жеке немесе резервтелген",
    },
    "INVALID_IDN": {
        "en": "The domain name is not valid",
        "ru": "Имя домена некорректно",
        "kk": "Домен атауы жарамсыз",
    },
    "IDN_HOST": {
        "en": "The domain uses non-Latin letters",
        "ru": "В домене есть нелатинские буквы",
        "kk": "Доменде латын емес әріптер бар",
    },
    "MIXED_SCRIPT_HOST": {
        "en": "The domain mixes Latin and Cyrillic letters",
        "ru": "В домене смешаны латинские и кириллические буквы",
        "kk": "Доменде латын және кирилл әріптері араласқан",
    },
    "SUSPICIOUS_TLD": {
        "en": "The domain ending is common in abuse reports",
        "ru": "Окончание домена часто встречается в жалобах на злоупотребления",
        "kk": "Домен соңы теріс пайдалану туралы шағымдарда жиі кездеседі",
    },
    "URL_SHORTENER": {
        "en": "A short link hides where it really goes",
        "ru": "Короткая ссылка скрывает настоящий адрес",
        "kk": "Қысқа сілтеме шынайы мекенжайды жасырады",
    },
    "DEEP_SUBDOMAIN": {
        "en": "The address has unusually many subdomain levels",
        "ru": "У адреса необычно много уровней поддоменов",
        "kk": "Мекенжайда субдомен деңгейлері тым көп",
    },
    "RANDOM_LOOKING_DOMAIN": {
        "en": "The domain name looks random",
        "ru": "Имя домена выглядит случайным",
        "kk": "Домен атауы кездейсоқ сияқты",
    },
    "UNKNOWN_SUFFIX": {
        "en": "The domain ending is not a known public suffix",
        "ru": "Окончание домена не входит в список известных",
        "kk": "Домен соңы белгілі тізімде жоқ",
    },
    "USERINFO_IN_URL": {
        "en": "Text before '@' hides the real site",
        "ru": 'Текст перед "@" скрывает настоящий сайт',
        "kk": '"@" белгісіне дейінгі мәтін шынайы сайтты жасырады',
    },
    "NO_TLS": {
        "en": "The link uses plain HTTP, not HTTPS",
        "ru": "Ссылка использует HTTP без шифрования",
        "kk": "Сілтеме шифрланбаған HTTP пайдаланады",
    },
    "UNUSUAL_SCHEME": {
        "en": "The link is not a normal web address",
        "ru": "Это не обычный веб-адрес",
        "kk": "Бұл әдеттегі веб-мекенжай емес",
    },
    "NONSTANDARD_PORT": {
        "en": "The link uses an unusual port",
        "ru": "Ссылка использует необычный порт",
        "kk": "Сілтеме әдеттен тыс портты пайдаланады",
    },
    "LONG_URL": {
        "en": "The link is very long",
        "ru": "Ссылка очень длинная",
        "kk": "Сілтеме өте ұзын",
    },
    "HEAVY_ENCODING": {
        "en": "The link has many encoded characters",
        "ru": "В ссылке много закодированных символов",
        "kk": "Сілтемеде кодталған таңбалар көп",
    },
    "CREDENTIAL_KEYWORDS_IN_PATH": {
        "en": "The path mentions login, payment or verification",
        "ru": "В пути есть слова про вход, оплату или проверку",
        "kk": "Жолда кіру, төлем немесе растау туралы сөздер бар",
    },
    "EXECUTABLE_DOWNLOAD": {
        "en": "The link points to a file that installs or runs a program",
        "ru": "Ссылка ведёт на файл, который устанавливает или запускает программу",
        "kk": "Сілтеме бағдарламаны орнататын немесе іске қосатын файлға апарады",
    },
    "THREAT_INTEL_MATCH": {
        "en": "Listed by {source} as a known threat",
        "ru": "Указан в источнике {source} как известная угроза",
        "kk": "{source} көзінде белгілі қауіп ретінде көрсетілген",
    },
    "OFFICIAL_DOMAIN": {
        "en": "The domain is on our list of {brand} domains",
        "ru": "Домен входит в наш список доменов {brand}",
        "kk": "Домен біздің {brand} домендері тізімінде бар",
    },
    "HOMOGRAPH_OF_BRAND": {
        "en": "Look-alike letters imitate {brand}",
        "ru": "Похожие буквы подделывают {brand}",
        "kk": "Ұқсас әріптер арқылы {brand} атауына еліктейді",
    },
    "BRAND_ON_UNOFFICIAL_DOMAIN": {
        "en": "Uses the {brand} name on a domain not on its list",
        "ru": "Использует имя {brand} на домене не из его списка",
        "kk": "{brand} атауын оның тізімінде жоқ доменде пайдаланады",
    },
    "TYPOSQUAT_OF_BRAND": {
        "en": "The domain differs from {brand} by one or two letters",
        "ru": "Домен отличается от {brand} на одну-две буквы",
        "kk": "Домен {brand} атауынан бір-екі әріппен ғана өзгеше",
    },
    "BRAND_IN_HOST": {
        "en": "Mentions {brand} but is not one of its domains",
        "ru": "Упоминает {brand}, но не является его доменом",
        "kk": "{brand} атауын қамтиды, бірақ оның домені емес",
    },
}


def t(table: dict[str, dict[Locale, str]], code: str, locale: Locale) -> str:
    entry = table.get(code)
    if entry is None:
        return code
    return entry.get(locale) or entry["en"]


def finding_text(code: str, args: tuple[tuple[str, str], ...], locale: Locale) -> str:
    template = t(FINDINGS, code, locale)
    values = dict(args)
    try:
        return template.format(**values)
    except (KeyError, IndexError, ValueError):
        return template
