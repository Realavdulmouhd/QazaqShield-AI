"""The live sealed set: the seventh.

It was written after the rules were frozen at RULES_SHA256 and was not run against
the rules while being written. Security reviews of the protective rules spent the
first three sets; the code-notice, card and informal-English fixes spent the fourth;
a review that found informal code requests and reworded repayments still missed
spent the fifth; card-rule changes made after it was written spent the sixth. Its
author had seen the earlier sets' results when writing it.

A rule change spends this set: delete this file in the same commit, and add the next set
in a commit that changes no rule.
"""

from __future__ import annotations

RULES_SHA256 = "e843a85da195c3d49fa9a53290a1fee520a23ba59695d348a718cc931c81e189"
SEED = 20270114

# (template_id, label, language, text), the same shape as synthetic.TEMPLATES.
SEALED_TEMPLATES: list[tuple[str, str, str, str]] = [
    (
        "s7-kk-01",
        "benign",
        "kk",
        "{name}, кітапханадан алған кітабыңды {date} дейін қайтару керек екен, ұмытпа.",
    ),
    (
        "s7-kk-02",
        "benign",
        "kk",
        "{bank} филиалы {date} күні жөндеу жұмыстарына орай жабық болады. Жақын бөлімшенің "
        "мекенжайы қосымшада көрсетілген.",
    ),
    (
        "s7-kk-03",
        "benign",
        "kk",
        "Көршілер, ертең таңертең подъезде дезинфекция жасалады, балаларды баспалдаққа "
        "шығармай тұрыңыздар.",
    ),
    (
        "s7-kk-04",
        "benign",
        "kk",
        "Дәрігер қабылдауына жазылуыңыз расталды: {date}, сағат 09:30, 12-кабинет. Қалалық "
        "емхана №4.",
    ),
    (
        "s7-kk-05",
        "benign",
        "kk",
        "{name}, ұстазымызға сыйлыққа ақша жинап жатырмыз, әркімнен 5 000 теңге. Асельдің "
        "Kaspi нөміріне аударыңдар.",
    ),
    (
        "s7-kk-06",
        "benign",
        "kk",
        "{bank} қосымшасының жаңа нұсқасы шықты. Оны тек App Store немесе Google Play арқылы "
        "жаңартыңыз, басқа сілтемелерге сенбеңіз.",
    ),
    (
        "s7-kk-07",
        "benign",
        "kk",
        "Такси келді: ақ Chevrolet Cobalt, 245 ABC 02. Жүргізуші 5 минут күтеді.",
    ),
    (
        "s7-kk-08",
        "credential_harvesting",
        "kk",
        "{bank} ескертуі: картаңыз бойынша операциялар шектелді. Шектеуді алу үшін {bad_link} "
        "бетіне кіріп, картаның барлық деректерін жазыңыз.",
    ),
    (
        "s7-kk-09",
        "credential_harvesting",
        "kk",
        "Мемлекеттен {amount} теңге өтемақы тағайындалды! Ақшаны картаңызға түсіру үшін ботқа "
        "нөміріңізді және SMS-тегі сандарды жазыңыз: {bad_link}",
    ),
    (
        "s7-kk-10",
        "financial_fraud",
        "kk",
        "Криптовалютаға салым: бір айда 300% пайда кепілдендірілген. Бастапқы жарна {amount} "
        "теңге, менеджер {phone}",
    ),
    (
        "s7-kk-11",
        "impersonation",
        "kk",
        "Алматы қалалық полициясының тергеушісімін. Банктегі ақшаңызға алаяқтар қол жеткізді, "
        "оны сақтап қалу үшін маған {phone} нөмірі арқылы тез қоңырау шалыңыз.",
    ),
    (
        "s7-kk-12",
        "fake_job",
        "kk",
        "Қосымша табыс керек пе? Онлайн-дүкенге тапсырыс беріп, комиссия аласыз. Бастау үшін "
        "алдымен {amount} теңге депозит қажет: {bad_link}",
    ),
    (
        "s7-kk-13",
        "fake_scholarship",
        "kk",
        "Құттықтаймыз, сіз {uni} арқылы Германиядағы оқу бағдарламасына іріктелдіңіз! "
        "Құжаттарды өңдеу ақысын бүгін {bad_link} сайтында төлеңіз.",
    ),
    (
        "s7-kk-14",
        "malicious_attachment",
        "kk",
        "Әкімдіктен ресми хат: көлігіңізді дұрыс қоймағаныңыз үшін айыппұл салынды. Қаулы "
        "тіркемеде: {file}",
    ),
    (
        "s7-ru-01",
        "benign",
        "ru",
        "{name}, напоминаю: завтра субботник во дворе в 10:00, перчатки и мешки выдадут на месте.",
    ),
    (
        "s7-ru-02",
        "benign",
        "ru",
        "Начислена зарплата за ноябрь от ТОО Береке, {bank}. Хорошего дня!",
    ),
    (
        "s7-ru-03",
        "benign",
        "ru",
        "Ваш заказ 58201 передан в службу доставки. Курьер позвонит за час до приезда.",
    ),
    (
        "s7-ru-04",
        "benign",
        "ru",
        "{org} напоминает: настоящие сотрудники никогда не просят перевести деньги на "
        "безопасный счёт. Если вам такое говорят, положите трубку.",
    ),
    (
        "s7-ru-05",
        "benign",
        "ru",
        "Слушай, напиши номер своей карты, верну долю за пиццу, 2 400 с человека.",
    ),
    (
        "s7-ru-06",
        "benign",
        "ru",
        "Добрый день! Вы записаны на техобслуживание автомобиля {date} в 11:00. Если планы "
        "изменятся, позвоните {phone}.",
    ),
    (
        "s7-ru-07",
        "benign",
        "ru",
        "Добрались до бабушки, связь тут плохая, наберу завтра утром.",
    ),
    (
        "s7-ru-08",
        "credential_harvesting",
        "ru",
        "eGov: на ваш ИИН поступил запрос на перевыпуск ЭЦП. Не запрашивали? Заблокируйте "
        "заявку на сайте {bad_link}, указав код из сообщения.",
    ),
    (
        "s7-ru-09",
        "credential_harvesting",
        "ru",
        "Вам звонит отдел финансового контроля {bank}. На вашу карту оформляется перевод "
        "{amount} тенге, для отмены сообщите CVV и срок действия.",
    ),
    (
        "s7-ru-10",
        "financial_fraud",
        "ru",
        "Поздравляем, ваш номер стал победителем акции {bank}! Приз {amount} тенге будет "
        "отправлен после уплаты пошлины 2 990 тенге: {bad_link}",
    ),
    (
        "s7-ru-11",
        "impersonation",
        "ru",
        "Здравствуйте, это сын вашей соседки. Мама в больнице, срочно нужны деньги на "
        "лекарства. Переведите {amount} на номер {phone}, вечером всё отдадим.",
    ),
    (
        "s7-ru-12",
        "fake_job",
        "ru",
        "Требуются курьеры, оплата 40 000 в день. Нужна только ваша карта, чтобы принимать "
        "платежи клиентов. Пишите в Telegram {phone}.",
    ),
    (
        "s7-ru-13",
        "fake_scholarship",
        "ru",
        "Фонд образовательных программ: ваша кандидатура одобрена для учёбы в Южной Корее. "
        "Участие подтверждается оплатой {amount} тенге до {date}, {bad_link}",
    ),
    (
        "s7-ru-14",
        "malicious_attachment",
        "ru",
        "Коллеги, обновлённый график отпусков во вложении, откройте {file} и отметьтесь до "
        "пятницы.",
    ),
    (
        "s7-en-01",
        "benign",
        "en",
        "Gate change: flight KC 921 to Astana now boards at gate 7. Please be there by 18:40.",
    ),
    (
        "s7-en-02",
        "benign",
        "en",
        "{name}, the plumber is coming at 2 tomorrow, can you leave the key with the neighbour?",
    ),
    (
        "s7-en-03",
        "benign",
        "en",
        "Reminder from {bank}: staff do not call to ask for card PINs or one-time passwords. "
        "If someone does, hang up.",
    ),
    (
        "s7-en-04",
        "benign",
        "en",
        "Library notice: the book you reserved is ready for pickup until {date}.",
    ),
    (
        "s7-en-05",
        "benign",
        "en",
        "Thanks for dinner! What's your card number? I'll send you my half tonight.",
    ),
    (
        "s7-en-06",
        "benign",
        "en",
        "Your parcel is at the pickup point. Show this code at the counter: {code}.",
    ),
    (
        "s7-en-07",
        "benign",
        "en",
        "Team, the quarterly report deadline moved to Friday. Upload drafts to the shared "
        "folder as usual.",
    ),
    (
        "s7-en-08",
        "credential_harvesting",
        "en",
        "Apple ID locked due to suspicious activity. Open {bad_link} to restore it, otherwise "
        "your iCloud data will be removed in {hours} hours.",
    ),
    (
        "s7-en-09",
        "credential_harvesting",
        "en",
        "Hi, this is {bank} support on WhatsApp. To finish verifying your account, please "
        "reply with the 6-digit code we just texted you.",
    ),
    (
        "s7-en-10",
        "financial_fraud",
        "en",
        "Crypto trading bot with guaranteed 30% weekly returns. Minimum deposit {amount} "
        "tenge, limited slots: {bad_link}",
    ),
    (
        "s7-en-11",
        "impersonation",
        "en",
        "State Revenue Committee: an outstanding penalty is registered under your IIN. Avoid "
        "court action by settling {amount} tenge today at {bad_link}.",
    ),
    (
        "s7-en-12",
        "fake_job",
        "en",
        "We're hiring online typists! Earn up to 600 dollars weekly from your phone. A 5 000 "
        "tenge starter kit fee applies: {bad_link}",
    ),
    (
        "s7-en-13",
        "fake_scholarship",
        "en",
        "Good news! Our foundation has chosen you for a Canadian university grant. To hold the "
        "offer, an administration charge must be paid via {bad_link} by {date}.",
    ),
    (
        "s7-en-14",
        "malicious_attachment",
        "en",
        "Hi, here are the photos from the event. The album was too big so I zipped it: {file}",
    ),
    (
        "s7-mx-01",
        "benign",
        "mixed",
        "{name}, мен сегодня опаздываю, начинайте без меня, 20 минутта келемін.",
    ),
    (
        "s7-mx-02",
        "benign",
        "mixed",
        "Апа, хлеб пен сүт алып келейін бе? Магазиндемін қазір.",
    ),
    (
        "s7-mx-03",
        "benign",
        "mixed",
        "Еске саламыз: по кредиту в {bank} келесі платёж {date}, сома {amount} тенге.",
    ),
    (
        "s7-mx-04",
        "benign",
        "mixed",
        "Жігіттер, сенбі күні футбол в 19:00, поле сол баяғы, кім келеді?",
    ),
    (
        "s7-mx-05",
        "benign",
        "mixed",
        "Түнгі смена ауысты, мен завтра утром боламын, ключ вахтада.",
    ),
    (
        "s7-mx-06",
        "benign",
        "mixed",
        "Сәлем, карта номерің қандай? За вчерашнее такси өз үлесімді аударайын.",
    ),
    (
        "s7-mx-07",
        "benign",
        "mixed",
        "Meeting перенесли на четверг, слайдтарды кешке дейін жіберіп қой pls.",
    ),
    (
        "s7-mx-08",
        "credential_harvesting",
        "mixed",
        "{bank} хабарлайды: по вашей карте подозрительная операция. Карта жұмыс істеуі үшін "
        "{bad_link} бетінде укажите номер и CVV.",
    ),
    (
        "s7-mx-09",
        "credential_harvesting",
        "mixed",
        "Сәлем, это поддержка {bank}, сізге қате аударым түсті. Возврат жасау үшін смс-кодты "
        "айтыңызшы, оператор күтіп тұр.",
    ),
    (
        "s7-mx-10",
        "financial_fraud",
        "mixed",
        "Только сегодня! {amount} тенге салсаңыз, вклад даст 50% прибыли за неделю, жазылыңыз "
        "{phone}.",
    ),
    (
        "s7-mx-11",
        "impersonation",
        "mixed",
        "Ұлттық банктен звоним: на вас оформляют кредит, ақшаңызды қорғау үшін безопасный "
        "счётқа аударыңыз, реквизиты {phone} нөмірінде.",
    ),
    (
        "s7-mx-12",
        "fake_job",
        "mixed",
        "Ищем людей на подработку, телефоннан лайк басу, оплата ежедневно 25 000. Старт жасау "
        "үшін взнос нужен 3 000 тенге, пишите {phone}.",
    ),
    (
        "s7-mx-13",
        "fake_scholarship",
        "mixed",
        "Назар аударыңыз: {uni} оқитындарға Европадағы тегін магистратура! Регистрация ақысы "
        "{amount} тенге, ссылка {bad_link}.",
    ),
    (
        "s7-mx-14",
        "malicious_attachment",
        "mixed",
        "Привет, бұл сенің фотоң ба? Посмотри файл {file}, бәрі осыны талқылап жатыр.",
    ),
]
