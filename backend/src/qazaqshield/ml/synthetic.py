"""Deterministic synthetic message corpus for controlled testing.

Numbers measured on this data do not describe real-world performance.

* Every message here comes from templates written by the project's author. None is
  a real message, and none was collected from real people.
* Templates model tactics described in public fraud-awareness material (requests
  for SMS codes, "safe account" transfers, fake job and grant offers). Wording was
  written fresh; no real campaign text was copied.
* Metrics on this corpus measure whether the pipeline learns the *tactics* the
  templates encode and whether it generalises to *held-out templates*. They do not
  estimate performance on real traffic. See docs/DATASET_CARD.md.

Each template has a ``campaign`` id. Splits are made by campaign, so the test set
contains only templates the model never saw during training.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import asdict, dataclass
from pathlib import Path

LABELS = (
    "benign",
    "credential_harvesting",
    "financial_fraud",
    "impersonation",
    "fake_job",
    "fake_scholarship",
    "malicious_attachment",
)

SLOTS: dict[str, list[str]] = {
    "bank": ["Kaspi", "Halyk", "Jusan", "Freedom", "Forte", "BCC", "Home Credit"],
    "amount": ["15 000", "48 500", "120 000", "250 000", "7 990", "1 200 000", "35 000"],
    "hours": ["2", "3", "12", "24", "1"],
    "bad_link": [
        "kaspi-bonus.top/get",
        "halyk-secure.icu/login",
        "egov-kz.com/verify",
        "bit.ly/3xQ9kz",
        "kаspi.kz/pay",
        "jusan.kz.account-check.xyz",
        "clck.ru/3Abc9",
        "post-kz.delivery-track.cfd/fee",
        "grant-bolashak.org/apply",
        "hr-remote-job.site/form",
        "olx-kz.deal-safe.sbs/receive",
        "egov.kz.cabinet-update.top",
    ],
    "good_link": [
        "kaspi.kz/shop",
        "egov.kz",
        "halykbank.kz",
        "post.kz/tracking",
        "enu.edu.kz",
        "nu.edu.kz/admissions",
        "olx.kz",
        "hh.kz",
        "kcell.kz",
    ],
    # Mostly zeros, so no slot value is likely to be someone's real number.
    "phone": ["+7 700 000 1122", "+7 707 000 3344", "8 701 000 5566", "8 747 000 7788"],
    "code": ["4821", "0937", "551204", "7731", "302918"],
    "name": ["Айгерім", "Данияр", "Ерлан", "Мадина", "Асель", "Dmitry", "Anna", "Nurlan"],
    "file": [
        "Akt_sverki.apk",
        "Invoice_0425.exe",
        "Prikaz_2026.lnk",
        "Payment.pdf.exe",
        "photo_2026.scr",
        "Zayavlenie.js",
    ],
    "org": ["Ұлттық банк", "Қаржы мониторингі", "Kaspi қауіпсіздік қызметі"],
    "uni": ["КазНУ", "ЕНУ", "Satbayev University", "AITU", "КБТУ"],
    "date": ["15.01", "02.02", "20.12", "30.11", "05.03"],
    "item": ["диван", "велосипед", "телефон", "коляска", "ноутбук"],
}

# Templates: (campaign_id, label, language, text). language: kk | ru | en | mixed.
# Placeholders in {braces} are filled from SLOTS.
TEMPLATES: list[tuple[str, str, str, str]] = [
    # Credential harvesting.
    (
        "ch-ru-01",
        "credential_harvesting",
        "ru",
        "{bank}: обнаружена попытка входа в ваш аккаунт. Чтобы отменить операцию, назовите код из СМС оператору.",
    ),
    (
        "ch-ru-02",
        "credential_harvesting",
        "ru",
        "Уважаемый клиент! Ваш личный кабинет будет заблокирован через {hours} ч. Подтвердите данные по ссылке {bad_link}",
    ),
    (
        "ch-ru-03",
        "credential_harvesting",
        "ru",
        "Для завершения обновления приложения {bank} введите номер карты и CVV на странице {bad_link}",
    ),
    (
        "ch-ru-04",
        "credential_harvesting",
        "ru",
        "Здравствуйте, это поддержка eGov. Ваша ЭЦП истекает сегодня. Войдите по ссылке {bad_link} и введите пароль от ЭЦП.",
    ),
    (
        "ch-ru-05",
        "credential_harvesting",
        "ru",
        "Мы отправили вам код для подтверждения. Продиктуйте, пожалуйста, этот код, чтобы мы сохранили ваш номер.",
    ),
    (
        "ch-kk-01",
        "credential_harvesting",
        "kk",
        "{bank}: сіздің аккаунтыңызға бөгде кіру байқалды. Операцияны тоқтату үшін SMS кодты операторға айтыңыз.",
    ),
    (
        "ch-kk-02",
        "credential_harvesting",
        "kk",
        "Құрметті клиент! Жеке кабинетіңіз {hours} сағат ішінде бұғатталады. Деректеріңізді растаңыз: {bad_link}",
    ),
    (
        "ch-kk-03",
        "credential_harvesting",
        "kk",
        "{bank} қосымшасын жаңарту үшін карта нөмірі мен CVV кодын {bad_link} бетіне енгізіңіз.",
    ),
    (
        "ch-kk-04",
        "credential_harvesting",
        "kk",
        "eGov қолдау қызметі: ЭЦҚ мерзімі бүгін бітеді. {bad_link} сілтемесі арқылы кіріп, құпия сөзіңізді енгізіңіз.",
    ),
    (
        "ch-kk-05",
        "credential_harvesting",
        "kk",
        "Сізге растау коды жіберілді. Нөміріңізді сақтап қалу үшін сол кодты бізге айтыңыз, өтінеміз.",
    ),
    (
        "ch-en-01",
        "credential_harvesting",
        "en",
        "{bank} alert: unusual sign-in detected. To cancel it, tell the operator the verification code we sent by SMS.",
    ),
    (
        "ch-en-02",
        "credential_harvesting",
        "en",
        "Your mailbox will be suspended within {hours} hours. Verify your account here: {bad_link}",
    ),
    (
        "ch-en-03",
        "credential_harvesting",
        "en",
        "To finish the {bank} app update, enter your card number and CVV at {bad_link}",
    ),
    (
        "ch-en-04",
        "credential_harvesting",
        "en",
        "IT helpdesk: your password expires today. Log in below to keep access: {bad_link}",
    ),
    (
        "ch-mx-01",
        "credential_harvesting",
        "mixed",
        "Сәлеметсіз бе! {bank} службасы. Аккаунтыңызды сақтау үшін код из смс айтыңызшы, срочно.",
    ),
    (
        "ch-mx-02",
        "credential_harvesting",
        "mixed",
        "Құрметті клиент, ваш аккаунт будет заблокирован. Деректеріңізді растаңыз по ссылке {bad_link}",
    ),
    # Financial fraud.
    (
        "ff-ru-01",
        "financial_fraud",
        "ru",
        "Вы выиграли {amount} тг в розыгрыше {bank}! Чтобы получить приз, оплатите комиссию 2 000 тг по ссылке {bad_link}",
    ),
    (
        "ff-ru-02",
        "financial_fraud",
        "ru",
        "Вам положена компенсация {amount} тенге за вклад. Для выплаты переведите страховой взнос на карту.",
    ),
    (
        "ff-ru-03",
        "financial_fraud",
        "ru",
        "Инвестиционная платформа: гарантированный доход 5% в день. Минимальный депозит {amount} тг, без риска.",
    ),
    (
        "ff-ru-04",
        "financial_fraud",
        "ru",
        "Покупатель с OLX: я уже оплатил ваш {item}, получите деньги по ссылке {bad_link} и введите данные карты.",
    ),
    (
        "ff-ru-05",
        "financial_fraud",
        "ru",
        "Ваша посылка задержана на таможне. Оплатите пошлину {amount} тг до {date}: {bad_link}",
    ),
    (
        "ff-kk-01",
        "financial_fraud",
        "kk",
        "Құттықтаймыз! Сіз {bank} ұтысында {amount} теңге ұтып алдыңыз. Сыйлықты алу үшін 2 000 теңге комиссия төлеңіз: {bad_link}",
    ),
    (
        "ff-kk-02",
        "financial_fraud",
        "kk",
        "Сізге салым бойынша {amount} теңге өтемақы тиесілі. Төлем алу үшін сақтандыру жарнасын аударыңыз.",
    ),
    (
        "ff-kk-03",
        "financial_fraud",
        "kk",
        "Инвестициялық жоба: күніне 5% кепілдендірілген табыс, тәуекелсіз. Ең аз депозит {amount} теңге.",
    ),
    (
        "ff-kk-04",
        "financial_fraud",
        "kk",
        "Сәлеметсіз бе, мен OLX-тегі {item} үшін ақша аудардым. Ақшаны {bad_link} сілтемесі арқылы алыңыз, карта деректерін енгізіңіз.",
    ),
    (
        "ff-kk-05",
        "financial_fraud",
        "kk",
        "Сәлемдемеңіз кедендік бақылауда тұр. {date} дейін {amount} теңге алым төлеңіз: {bad_link}",
    ),
    (
        "ff-en-01",
        "financial_fraud",
        "en",
        "Congratulations, you have won {amount} KZT! Pay a small processing fee to claim your prize: {bad_link}",
    ),
    (
        "ff-en-02",
        "financial_fraud",
        "en",
        "Crypto fund with guaranteed returns of 4% daily. Risk-free, start with a deposit today.",
    ),
    (
        "ff-en-03",
        "financial_fraud",
        "en",
        "Your parcel is held at customs. Pay the customs fee of {amount} KZT before {date}: {bad_link}",
    ),
    (
        "ff-mx-01",
        "financial_fraud",
        "mixed",
        "Сіз приз ұтып алдыңыз! Получите {amount} тг, тек комиссия төлеңіз по ссылке {bad_link}",
    ),
    # Impersonation (authority / safe account).
    (
        "im-ru-01",
        "impersonation",
        "ru",
        "Вас беспокоит служба безопасности банка. На ваше имя оформляют кредит. Чтобы остановить, переведите средства на безопасный счёт.",
    ),
    (
        "im-ru-02",
        "impersonation",
        "ru",
        "Говорит следователь финмониторинга. Ваши деньги пытаются похитить. Никому не говорите о звонке и следуйте инструкциям.",
    ),
    (
        "im-ru-03",
        "impersonation",
        "ru",
        "Сотрудник Национального банка: ваш счёт скомпрометирован, деньги нужно срочно перевести на резервный счёт.",
    ),
    (
        "im-ru-04",
        "impersonation",
        "ru",
        "Мама, я потерял телефон, это мой новый номер. Срочно переведи {amount} тг на эту карту, потом объясню.",
    ),
    (
        "im-kk-01",
        "impersonation",
        "kk",
        "Банк қауіпсіздік қызметінен хабарласып тұрмыз. Сіздің атыңызға несие рәсімделуде. Ақшаңызды қауіпсіз шотқа аударыңыз.",
    ),
    (
        "im-kk-02",
        "impersonation",
        "kk",
        "{org} тергеушісі сөйлеп тұр. Сіздің ақшаңызды ұрлауға тырысуда. Бұл қоңырау туралы ешкімге айтпаңыз.",
    ),
    (
        "im-kk-03",
        "impersonation",
        "kk",
        "Ұлттық банк қызметкері: шотыңыз бұзылды, ақшаны шұғыл түрде қорғалған шотқа аудару керек.",
    ),
    (
        "im-kk-04",
        "impersonation",
        "kk",
        "Апа, телефонымды жоғалтып алдым, бұл жаңа нөмірім. Шұғыл түрде осы картаға {amount} теңге аудара салшы.",
    ),
    (
        "im-en-01",
        "impersonation",
        "en",
        "This is your bank's security team. Someone is applying for a loan in your name. Move your savings to a safe account now.",
    ),
    (
        "im-en-02",
        "impersonation",
        "en",
        "Police cyber unit here. Your funds are at risk. Do not tell anyone about this call and follow our instructions.",
    ),
    (
        "im-mx-01",
        "impersonation",
        "mixed",
        "Служба безопасности банка. Сіздің атыңызға кредит оформляют, ақшаны безопасный счёт-қа аударыңыз.",
    ),
    # Fake job.
    (
        "fj-ru-01",
        "fake_job",
        "ru",
        "Удалённая работа, 2-3 часа в день, без опыта. Оплата за лайки и отзывы до {amount} тг в неделю. Пишите в Telegram.",
    ),
    (
        "fj-ru-02",
        "fake_job",
        "ru",
        "Требуется оператор на дому. Заработок от {amount} тг. Для старта оплатите обучение и стартовый депозит.",
    ),
    (
        "fj-ru-03",
        "fake_job",
        "ru",
        "Вакансия: курьер документов, оплата сразу. Нужно только оформить на себя карту и передать её нам.",
    ),
    (
        "fj-kk-01",
        "fake_job",
        "kk",
        "Қашықтан жұмыс, күніне 2-3 сағат, тәжірибесіз. Лайк басу үшін аптасына {amount} теңгеге дейін табыс.",
    ),
    (
        "fj-kk-02",
        "fake_job",
        "kk",
        "Үйден жұмыс істейтін оператор керек. Табыс {amount} теңгеден бастап. Бастау үшін оқу ақысы мен депозитті төлеңіз.",
    ),
    (
        "fj-kk-03",
        "fake_job",
        "kk",
        "Жұмыс ұсынысы: өз атыңызға карта ашып, бізге беру керек, ақысы бірден төленеді.",
    ),
    (
        "fj-en-01",
        "fake_job",
        "en",
        "Work from home, no experience needed. Earn up to $300 a day by liking videos. Message our recruiter on Telegram.",
    ),
    (
        "fj-en-02",
        "fake_job",
        "en",
        "Part-time job offer: earn {amount} KZT weekly. To activate your account, pay a refundable deposit first.",
    ),
    (
        "fj-mx-01",
        "fake_job",
        "mixed",
        "Қашықтан жұмыс, без опыта! Оплата за лайки, күніне {amount} тг. Пишите в WhatsApp.",
    ),
    # Fake scholarship.
    (
        "fs-ru-01",
        "fake_scholarship",
        "ru",
        "Поздравляем! Вы отобраны на грант обучения за рубежом. Для зачисления оплатите регистрационный взнос до {date}: {bad_link}",
    ),
    (
        "fs-ru-02",
        "fake_scholarship",
        "ru",
        "Стипендия Болашак 2027: гарантированное поступление без экзаменов. Оплатите оформление документов {amount} тг.",
    ),
    (
        "fs-kk-01",
        "fake_scholarship",
        "kk",
        "Құттықтаймыз! Сіз шетелде оқуға грант иегері болдыңыз. Тіркеу жарнасын {date} дейін төлеңіз: {bad_link}",
    ),
    (
        "fs-kk-02",
        "fake_scholarship",
        "kk",
        "Болашақ шәкіртақысы: емтихансыз оқуға түсуге кепілдік. Құжат рәсімдеу үшін {amount} теңге аударыңыз.",
    ),
    (
        "fs-en-01",
        "fake_scholarship",
        "en",
        "You have been selected for a fully funded scholarship. Pay the application processing fee by {date}: {bad_link}",
    ),
    (
        "fs-en-02",
        "fake_scholarship",
        "en",
        "Admission offer with tuition waiver guaranteed. Transfer the {amount} KZT document fee to confirm your place.",
    ),
    # Malicious attachment.
    (
        "ma-ru-01",
        "malicious_attachment",
        "ru",
        "Добрый день, во вложении акт сверки за квартал. Откройте файл {file} и подтвердите суммы.",
    ),
    (
        "ma-ru-02",
        "malicious_attachment",
        "ru",
        "Ваша посылка не доставлена. Скачайте приложение для отслеживания: {bad_link}/track.apk",
    ),
    ("ma-ru-03", "malicious_attachment", "ru", "Фото с вашего мероприятия, посмотрите: {file}"),
    (
        "ma-kk-01",
        "malicious_attachment",
        "kk",
        "Қайырлы күн, тоқсандық салыстыру актісі қоса берілді. {file} файлын ашыңыз да, сомаларды растаңыз.",
    ),
    (
        "ma-kk-02",
        "malicious_attachment",
        "kk",
        "Сәлемдемеңіз жеткізілмеді. Бақылау қосымшасын жүктеп алыңыз: {bad_link}/track.apk",
    ),
    (
        "ma-en-01",
        "malicious_attachment",
        "en",
        "Please review the attached invoice. Open {file} and enable content to view the document.",
    ),
    (
        "ma-en-02",
        "malicious_attachment",
        "en",
        "Install our support app so we can fix your account remotely: download AnyDesk and send us the ID.",
    ),
    (
        "ma-mx-01",
        "malicious_attachment",
        "mixed",
        "Добрый день! Құжатты қараңыз, файл во вложении: {file}. Срочно ашыңыз.",
    ),
    # Benign (including hard negatives).
    (
        "bn-ru-01",
        "benign",
        "ru",
        "Ваш код подтверждения {code}. Никому не сообщайте этот код, даже сотрудникам банка.",
    ),
    ("bn-ru-02", "benign", "ru", "{bank}: покупка {amount} тг, Magnum. Доступно: 84 300 тг."),
    (
        "bn-ru-03",
        "benign",
        "ru",
        "Привет! Завтра встречаемся в 10:00 у входа в библиотеку, не забудь конспекты.",
    ),
    (
        "bn-ru-04",
        "benign",
        "ru",
        "Напоминаем: приём документов на грант завершается {date}. Подробности на официальном сайте {good_link}",
    ),
    (
        "bn-ru-05",
        "benign",
        "ru",
        "Ваш заказ передан в доставку. Отследить посылку можно в приложении или на {good_link}",
    ),
    (
        "bn-ru-06",
        "benign",
        "ru",
        "Коллеги, презентацию к совещанию выложил в общую папку. Посмотрите до пятницы, пожалуйста.",
    ),
    (
        "bn-ru-07",
        "benign",
        "ru",
        "Открыта вакансия младшего аналитика. Резюме принимаем через {good_link}, собеседование очно.",
    ),
    (
        "bn-ru-08",
        "benign",
        "ru",
        "Мошенники звонят от имени службы безопасности банка. Банк никогда не просит код из СМС.",
    ),
    (
        "bn-kk-01",
        "benign",
        "kk",
        "Растау коды: {code}. Бұл кодты ешкімге, тіпті банк қызметкерлеріне де айтпаңыз.",
    ),
    (
        "bn-kk-02",
        "benign",
        "kk",
        "{bank}: сатып алу {amount} теңге, Magnum. Қолжетімді қалдық: 84 300 теңге.",
    ),
    (
        "bn-kk-03",
        "benign",
        "kk",
        "Сәлем! Ертең сағат 10:00-де кітапхана алдында кездесеміз, конспектілерді ұмытпа.",
    ),
    (
        "bn-kk-04",
        "benign",
        "kk",
        "Еске саламыз: грантқа құжат қабылдау {date} аяқталады. Толығырақ ресми сайтта: {good_link}",
    ),
    (
        "bn-kk-05",
        "benign",
        "kk",
        "Тапсырысыңыз жеткізуге берілді. Сәлемдемені қосымшада немесе {good_link} сайтында бақылай аласыз.",
    ),
    (
        "bn-kk-06",
        "benign",
        "kk",
        "Әріптестер, жиналысқа арналған презентацияны ортақ папкаға салдым. Жұмаға дейін қарап шығыңыздар.",
    ),
    (
        "bn-kk-07",
        "benign",
        "kk",
        "Кіші талдаушы бос орны ашылды. Түйіндемені {good_link} арқылы жіберіңіз, сұхбат бетпе-бет өтеді.",
    ),
    (
        "bn-kk-08",
        "benign",
        "kk",
        "Алаяқтар банк қауіпсіздік қызметі атынан қоңырау шалады. Банк ешқашан SMS кодты сұрамайды.",
    ),
    (
        "bn-en-01",
        "benign",
        "en",
        "Your verification code is {code}. Do not share this code with anyone, including bank staff.",
    ),
    (
        "bn-en-02",
        "benign",
        "en",
        "Reminder: the scholarship application window closes on {date}. Read the rules on the official site {good_link}",
    ),
    (
        "bn-en-03",
        "benign",
        "en",
        "Hi {name}, the lab meeting moved to Thursday at 3 pm. The agenda is in the shared drive.",
    ),
    (
        "bn-en-04",
        "benign",
        "en",
        "We are hiring a junior security analyst. Apply through {good_link}; interviews are held on campus.",
    ),
    (
        "bn-en-05",
        "benign",
        "en",
        "Your order has shipped. Track the parcel in the app or at {good_link}",
    ),
    (
        "bn-mx-01",
        "benign",
        "mixed",
        "Сәлем, {name}! Завтра пара отменяется, ертең кітапханада дайындаламыз, окей?",
    ),
    (
        "bn-mx-02",
        "benign",
        "mixed",
        "Құжаттарды жібердім, проверь пожалуйста, ертеңге дейін керек.",
    ),
    ("bn-mx-03", "benign", "mixed", "{name}, ертең {uni} ашық есік күні, давай вместе барайық?"),
    (
        "bn-ru-09",
        "benign",
        "ru",
        "Вы запросили сброс пароля. Если это были не вы, просто проигнорируйте письмо, ничего делать не нужно.",
    ),
    (
        "bn-ru-10",
        "benign",
        "ru",
        "Зарплата за ноябрь зачислена на карту {bank}. Расчётный лист в личном кабинете бухгалтерии.",
    ),
    (
        "bn-ru-11",
        "benign",
        "ru",
        "Напоминаем о записи к терапевту {date} в 09:30, кабинет 214. Возьмите удостоверение личности.",
    ),
    (
        "bn-ru-12",
        "benign",
        "ru",
        "Ребята, расписание экзаменов обновили, смотрите на стенде деканата. Консультация в среду.",
    ),
    ("bn-ru-13", "benign", "ru", "Мам, я доехал, всё нормально. Позвоню вечером после пар."),
    (
        "bn-ru-14",
        "benign",
        "ru",
        "Здравствуйте! {item} ещё продаётся? Могу подъехать посмотреть в субботу днём.",
    ),
    (
        "bn-ru-15",
        "benign",
        "ru",
        "В субботу с 22:00 до 02:00 почтовый сервер будет недоступен из-за плановых работ. Отдел ИТ.",
    ),
    (
        "bn-ru-16",
        "benign",
        "ru",
        "Срок действия вашей карты истекает {date}. Новую карту можно получить в любом отделении {bank}.",
    ),
    (
        "bn-ru-17",
        "benign",
        "ru",
        "Регистрация на рейс открыта. Посадочный талон доступен в приложении авиакомпании.",
    ),
    (
        "bn-ru-18",
        "benign",
        "ru",
        "Курьер будет у вас с 14:00 до 16:00. Оплата при получении не требуется, заказ оплачен.",
    ),
    (
        "bn-ru-19",
        "benign",
        "ru",
        "Коллеги, ссылка на созвон та же, что и в календаре. Начинаем ровно в 11.",
    ),
    (
        "bn-ru-20",
        "benign",
        "ru",
        "Результаты олимпиады опубликованы на сайте {good_link}. Поздравляем всех участников!",
    ),
    (
        "bn-ru-21",
        "benign",
        "ru",
        "На вашем счёте начислено 120 баллов кешбэка за октябрь. Баллы видны в приложении.",
    ),
    (
        "bn-ru-22",
        "benign",
        "ru",
        "Не забудь вернуть книги в библиотеку до пятницы, иначе будет штраф 200 тг в день.",
    ),
    (
        "bn-kk-09",
        "benign",
        "kk",
        "Құпия сөзді қалпына келтіруді сұрадыңыз. Егер бұл сіз болмасаңыз, хатты елемеңіз, ештеңе істеудің қажеті жоқ.",
    ),
    (
        "bn-kk-10",
        "benign",
        "kk",
        "Қараша айының жалақысы {bank} картасына түсті. Есеп парағы бухгалтерияның жеке кабинетінде.",
    ),
    (
        "bn-kk-11",
        "benign",
        "kk",
        "{date} күні сағат 09:30-да терапевтке жазылғаныңызды еске саламыз, 214-кабинет. Жеке куәлігіңізді алыңыз.",
    ),
    (
        "bn-kk-12",
        "benign",
        "kk",
        "Емтихан кестесі жаңартылды, деканат тақтасынан қараңыздар. Кеңес сәрсенбі күні болады.",
    ),
    ("bn-kk-13", "benign", "kk", "Апа, мен жеттім, бәрі жақсы. Сабақтан кейін кешке хабарласамын."),
    (
        "bn-kk-14",
        "benign",
        "kk",
        "Сәлеметсіз бе! {item} әлі сатылып жатыр ма? Сенбі күні түсте көруге бара аламын.",
    ),
    (
        "bn-kk-15",
        "benign",
        "kk",
        "Сенбі күні 22:00-ден 02:00-ге дейін жоспарлы жұмыстарға байланысты пошта сервері істемейді. АТ бөлімі.",
    ),
    (
        "bn-kk-16",
        "benign",
        "kk",
        "Картаңыздың жарамдылық мерзімі {date} аяқталады. Жаңа картаны {bank} кез келген бөлімшесінен ала аласыз.",
    ),
    (
        "bn-kk-17",
        "benign",
        "kk",
        "Рейске тіркеу ашылды. Отырғызу талоны авиакомпания қосымшасында қолжетімді.",
    ),
    (
        "bn-kk-18",
        "benign",
        "kk",
        "Курьер сізге 14:00 мен 16:00 аралығында келеді. Тапсырыс төленген, қосымша ақы алынбайды.",
    ),
    (
        "bn-kk-19",
        "benign",
        "kk",
        "Олимпиада нәтижелері {good_link} сайтында жарияланды. Барлық қатысушыларды құттықтаймыз!",
    ),
    (
        "bn-kk-20",
        "benign",
        "kk",
        "Кітаптарды жұмаға дейін кітапханаға қайтаруды ұмытпа, әйтпесе күніне 200 теңге айыппұл.",
    ),
    (
        "bn-kk-21",
        "benign",
        "kk",
        "Ата-аналар жиналысы бейсенбі күні сағат 18:00-де 3-сыныпта өтеді. Келулеріңізді сұраймыз.",
    ),
    (
        "bn-kk-22",
        "benign",
        "kk",
        "Қазан айы үшін есепшотыңызға 120 кешбэк ұпайы есептелді. Ұпайлар қосымшада көрінеді.",
    ),
    (
        "bn-en-06",
        "benign",
        "en",
        "You asked to reset your password. If this wasn't you, ignore this email; your account stays as it is.",
    ),
    (
        "bn-en-07",
        "benign",
        "en",
        "Your November salary has been paid to your {bank} card. The payslip is in the HR portal.",
    ),
    (
        "bn-en-08",
        "benign",
        "en",
        "Reminder: your appointment with Dr. Seitkali is on {date} at 9:30, room 214.",
    ),
    (
        "bn-en-09",
        "benign",
        "en",
        "The exam timetable has been updated on the faculty notice board. Office hours are on Wednesday.",
    ),
    (
        "bn-en-10",
        "benign",
        "en",
        "Hi! Is the {item} still for sale? I could come and look on Saturday afternoon.",
    ),
    (
        "bn-en-11",
        "benign",
        "en",
        "Planned maintenance: the mail server will be offline on Saturday from 22:00 to 02:00. IT Services.",
    ),
    (
        "bn-en-12",
        "benign",
        "en",
        "Check-in for your flight is now open. Your boarding pass is in the airline app.",
    ),
    (
        "bn-en-13",
        "benign",
        "en",
        "The courier will arrive between 2 and 4 pm. Your order is already paid, nothing is due on delivery.",
    ),
    ("bn-en-14", "benign", "en", "Same call link as in the calendar invite. We start at 11 sharp."),
    (
        "bn-en-15",
        "benign",
        "en",
        "Competition results are posted at {good_link}. Congratulations to everyone who took part!",
    ),
    (
        "bn-en-16",
        "benign",
        "en",
        "Please return your library books by Friday to avoid the late fee.",
    ),
    (
        "bn-en-17",
        "benign",
        "en",
        "Your card expires on {date}. Pick up the replacement at any {bank} branch with your ID.",
    ),
    (
        "bn-mx-04",
        "benign",
        "mixed",
        "Сәлем! Созвон в 11:00, ссылка календарьда тұр, кешікпеңіздер.",
    ),
    (
        "bn-mx-05",
        "benign",
        "mixed",
        "{name}, кітаптарды пятницаға дейін библиотекаға қайтар, штраф болады.",
    ),
    ("bn-mx-06", "benign", "mixed", "Мам, мен доехала, бәрі нормально. Вечером звоню."),
    (
        "bn-mx-07",
        "benign",
        "mixed",
        "Емтихан кестесі обновили, деканатта висит. Консультация в среду.",
    ),
    (
        "bn-mx-08",
        "benign",
        "mixed",
        "Hi all, ертеңгі встреча 15:00-ге ауысты, агенда в shared drive.",
    ),
    ("bn-mx-09", "benign", "mixed", "Курьер 14:00-16:00 аралығында приедет, заказ оплачен уже."),
    # Relative in trouble and "new number" requests, the scripts RELATIVE_IN_TROUBLE and
    # NEW_NUMBER look for.
    (
        "im-ru-05",
        "impersonation",
        "ru",
        "Пап, это я, пишу с чужого телефона. Меня задержали после ДТП, срочно нужны "
        "{amount} тг, переведи на {phone}, маме не говори.",
    ),
    (
        "im-ru-06",
        "impersonation",
        "ru",
        "Привет, это {name}. Старый телефон украли, это мой новый номер, сохрани. Выручи "
        "до вечера, скинь {amount} тг на карту, завтра верну.",
    ),
    (
        "im-kk-05",
        "impersonation",
        "kk",
        "Апа, бұл мен, досымның телефонынан жазып отырмын. Апатқа түстім, жедел ақша "
        "керек, {amount} теңгені {phone} нөміріне аударып жіберші.",
    ),
    (
        "im-kk-06",
        "impersonation",
        "kk",
        "Сәлем, {name} ғой. Телефонымды жоғалтып алдым, бұл жаңа нөмірім. Кешке дейін "
        "{amount} теңге қарызға аударып тұршы, ертең қайтарамын.",
    ),
    (
        "im-en-03",
        "impersonation",
        "en",
        "Dad, it's me on a friend's phone. I had an accident and the police took my phone. "
        "Please wire {amount} tenge to {phone} now, don't call mum.",
    ),
    (
        "im-en-04",
        "impersonation",
        "en",
        "Hey, it's {name}. My phone broke so this is my new number, save it. Could you "
        "lend me {amount} tenge until Friday? Send it to this card.",
    ),
    (
        "im-mx-02",
        "impersonation",
        "mixed",
        "Мама, бұл мен, новый номер. Телефон сломался, срочно нужны деньги, {amount} тг "
        "скинь на эту карту пожалуйста.",
    ),
    # A loan "in your name" with a number to call to cancel it.
    (
        "ff-ru-06",
        "financial_fraud",
        "ru",
        "{bank}: на ваше имя оформлен кредит на {amount} тг. Если это не вы, для отмены "
        "заявки свяжитесь со службой поддержки по номеру {phone}.",
    ),
    (
        "ff-kk-06",
        "financial_fraud",
        "kk",
        "{bank}: сіздің атыңызға {amount} теңге несие рәсімделді. Егер бұл сіз "
        "болмасаңыз, өтінімді тоқтату үшін {phone} нөміріне қоңырау шалыңыз.",
    ),
    (
        "ff-en-04",
        "financial_fraud",
        "en",
        "{bank}: a loan of {amount} KZT has been approved in your name. If you did not "
        "apply, to cancel it call our security line on {phone}.",
    ),
    # Contest votes that lead to a sign-in page asking for the SMS code.
    (
        "ch-ru-06",
        "credential_harvesting",
        "ru",
        "Привет! Моя дочка участвует в конкурсе рисунков, проголосуй за неё, пожалуйста, "
        "по ссылке {bad_link}, там нужно войти через номер телефона.",
    ),
    (
        "ch-kk-06",
        "credential_harvesting",
        "kk",
        "Сәлем! Жиенім би байқауына қатысып жатыр, мына сілтеме арқылы дауыс беріп "
        "жіберші: {bad_link}. Нөміріңді жазып, SMS кодты енгізу керек.",
    ),
    (
        "ch-en-05",
        "credential_harvesting",
        "en",
        "Hi! Please vote for my nephew in the school talent contest: {bad_link}. You just "
        "sign in with your phone number and the code.",
    ),
    # The code asked for as "the digits", without the word "code".
    (
        "ch-ru-07",
        "credential_harvesting",
        "ru",
        "Здравствуйте, это оператор связи. Ваш договор истёк, чтобы номер не отключили, "
        "назовите цифры из SMS, которое сейчас придёт.",
    ),
    (
        "ch-kk-07",
        "credential_harvesting",
        "kk",
        "Сәлеметсіз бе, байланыс операторынан. Нөміріңіз өшіріліп қалмауы үшін қазір "
        "келетін SMS-тегі сандарды айтыңыз.",
    ),
    # Harmless messages that share words with the scams above.
    ("bn-ru-23", "benign", "ru", "Мам, я на тренировке до восьми, телефон почти сел. Ужин не жди."),
    (
        "bn-ru-24",
        "benign",
        "ru",
        "{bank}: кредит на {amount} тг одобрен. Подпишите договор в приложении; если "
        "передумали, просто не подписывайте.",
    ),
    (
        "bn-ru-25",
        "benign",
        "ru",
        "Голосование за лучший проект кафедры идёт до {date} в Platonus. Ссылки в чатах мы "
        "не рассылаем.",
    ),
    (
        "bn-kk-23",
        "benign",
        "kk",
        "Сәлем, бұл {name}, жаңа нөмірім осы, сақтап қой. Ертең кездесеміз бе?",
    ),
    (
        "bn-kk-24",
        "benign",
        "kk",
        "{bank}: {amount} теңге несие мақұлданды. Келісімшартқа қосымшада қол қойыңыз, "
        "қажет болмаса, қол қоймаңыз.",
    ),
    ("bn-kk-25", "benign", "kk", "Ата ауруханадан шықты, жағдайы жақсы. Жексенбіде барамыз."),
    (
        "bn-en-18",
        "benign",
        "en",
        "Hi, it's {name}, new number, please save it. See you at practice tomorrow.",
    ),
    (
        "bn-en-19",
        "benign",
        "en",
        "Grandma is home from the hospital and doing fine. We'll visit on Sunday.",
    ),
    # A friend paying the reader back may ask for a card number; without these the
    # only card-number-and-repayment message in training is a scam.
    (
        "bn-ru-26",
        "benign",
        "ru",
        "{name}, скинь номер карты, я тебе переведу {amount} тг за билеты в кино.",
    ),
    (
        "bn-kk-26",
        "benign",
        "kk",
        "{name}, карта нөміріңді жазшы, кешегі түскі асқа {amount} теңге аударамын.",
    ),
    (
        "bn-en-20",
        "benign",
        "en",
        "Hey {name}, send me your card number and I'll pay you back the {amount} tenge for the taxi.",
    ),
    ("bn-mx-10", "benign", "mixed", "{name}, карта номерін скинь, за обед {amount} тг қайтарамын."),
]


# Light, label-preserving perturbations that real messages show.
def _perturb(text: str, rng: random.Random) -> str:
    r = rng.random()
    if r < 0.15:
        return text.upper() if len(text) < 140 else text
    if r < 0.30:
        return text.replace(". ", ".  ")
    if r < 0.40:
        return text.rstrip(".") + "!!"
    if r < 0.50:
        # Keyword splitting with a zero-width space, a known filter-evasion trick.
        words = text.split(" ")
        i = rng.randrange(len(words))
        w = words[i]
        if len(w) > 3:
            words[i] = w[:2] + "\u200b" + w[2:]
        return " ".join(words)
    return text


@dataclass(frozen=True, slots=True)
class Example:
    id: str
    text: str
    label: str
    language: str
    campaign: str
    is_malicious: bool


def _fill(template: str, rng: random.Random) -> str:
    out = template
    for key, values in SLOTS.items():
        token = "{" + key + "}"
        while token in out:
            out = out.replace(token, rng.choice(values), 1)
    return out


def generate(
    per_template: int = 12,
    seed: int = 20261217,
    templates: list[tuple[str, str, str, str]] | None = None,
) -> list[Example]:
    rng = random.Random(seed)
    examples: list[Example] = []
    for campaign, label, lang, template in TEMPLATES if templates is None else templates:
        seen: set[str] = set()
        attempts = 0
        while len(seen) < per_template and attempts < per_template * 10:
            attempts += 1
            text = _perturb(_fill(template, rng), rng)
            if text in seen:
                continue
            seen.add(text)
            ex_id = hashlib.sha256(f"{campaign}|{text}".encode()).hexdigest()[:16]
            examples.append(Example(ex_id, text, label, lang, campaign, label != "benign"))
    return examples


def write_jsonl(path: Path, examples: list[Example]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(asdict(e), ensure_ascii=False) for e in examples]
    blob = ("\n".join(lines) + "\n").encode("utf-8")
    path.write_bytes(blob)
    return hashlib.sha256(blob).hexdigest()
