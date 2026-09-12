export const LOCALES = ["kk", "ru", "en"] as const;
export type Locale = (typeof LOCALES)[number];

export function isLocale(v: string): v is Locale {
  return (LOCALES as readonly string[]).includes(v);
}

const en = {
  langName: "English",
  nav: { scan: "Check", history: "History", learn: "Learn", method: "Method", model: "Model", privacy: "Privacy", signin: "Sign in", account: "Account" },
  tagline: "Checks messages and links for phishing and fraud in Kazakh, Russian and English.",
  disclaimer:
    "Independent project. Not a government service and not affiliated with any bank or authority named here.",
  scan: {
    title: "Check a message",
    tabMessage: "Message",
    tabUrl: "Link",
    messageLabel: "Paste the message you received",
    messageHint: "SMS, WhatsApp, Telegram, e-mail. The text is analysed and not stored.",
    urlLabel: "Paste a link",
    urlHint: "We read the address only. The page is never opened.",
    submit: "Check",
    checking: "Checking…",
    clear: "Clear",
    chars: "characters",
    example: "Try an example",
  },
  report: {
    heading: "Assessment",
    risk: "Risk",
    category: "Pattern",
    score: "Risk score",
    scoreNote: "Ranks risk from the evidence below. It is not the probability that this is a scam.",
    confidence: "Model confidence",
    confidenceNote: "How sure the text model is about the pattern, on data like its training data.",
    language: "Language detected",
    evidence: "Evidence in the text",
    evidenceNone: "No known tactic phrases were found in the text.",
    signals: "Signals",
    links: "Links",
    noLinks: "No links found.",
    breakdown: "How the score was built",
    whatToDo: "What to do",
    limits: "Limits of this check",
    source: "Source",
    sources: { rule: "rule", url: "link", normalization: "hidden characters", threat_intel: "threat list", model: "model" },
    severity: "Severity",
    weight: "Weight",
    finding: "Finding",
    host: "Host",
    official: "On our list of official domains for",
    imitates: "Imitates",
    modelVersion: "Model",
    rulesOnly: "rules and link checks only",
    feedbackQ: "Was this assessment right?",
    feedbackRight: "Yes",
    feedbackFP: "No, it is safe",
    feedbackFN: "No, it is a scam",
    feedbackThanks: "Thank you. Your report helps us measure errors.",
    feedbackError: "Could not send feedback.",
  },
  components: { text: "Text (model + tactics)", tactic_rules: "Tactic phrases", url: "Links", obfuscation: "Hidden characters", model_p_non_benign: "Model: not benign" },
  risk: { low: "Low", medium: "Medium", high: "High", critical: "Critical" },
  categories: {
    benign: "No fraud pattern found",
    phishing: "Phishing link",
    credential_harvesting: "Asks for codes or credentials",
    financial_fraud: "Money scam",
    impersonation: "Impersonation",
    fake_job: "Fake job offer",
    fake_scholarship: "Fake grant or scholarship",
    malicious_attachment: "Dangerous file or app",
    social_engineering: "Manipulation",
    unknown: "Not enough to judge",
  } as Record<string, string>,
  langs: { kk: "Kazakh", ru: "Russian", en: "English", mixed: "Mixed", unknown: "Unknown", "n/a": "Link check (no text)" } as Record<string, string>,
  errors: {
    generic: "Something went wrong. Try again.",
    rate: "Too many checks in a minute. Wait a moment and try again.",
    tooLong: "The text is too long (20 000 characters at most).",
    unavailable: "The analysis service is not reachable right now.",
    invalid: "This input could not be checked. Check it and try again.",
  },
  history: {
    title: "History",
    note: "Kept only in this browser. We store no message text on our servers; this list holds the result summary, not the message.",
    empty: "Nothing here yet. Results of checks you run in this browser appear here.",
    clear: "Clear history",
    when: "When",
    what: "Type",
    result: "Result",
  },
  learn: { title: "How these scams work" },
  model: {
    title: "Model evaluation",
    intro: "All numbers on this page come from the evaluation file published with the active model.",
    warningTitle: "Read before quoting these numbers",
    warningText: "Synthetic data. These numbers do not estimate real-world performance.",
    protocolText: "Five folds, split by template: every test fold holds only templates the model never saw. The fusion weight and thresholds are chosen inside each training fold.",
    colEce: "ECE (top label)",
    systems: "Systems compared",
    protocol: "Protocol",
    data: "Training data",
    confusion: "Confusion matrix of the primary system (pooled over test folds)",
    predicted: "Predicted",
    actual: "Actual",
    perLang: "Binary F1 by language",
    fusedTitle: "What users see: the fused risk level",
    fusedIntro: "Every held-out message was scored by the full pipeline with that fold's model. A false alarm is a harmless message shown at the given level or above. Thresholds were chosen on the training folds only.",
    fusedLevelMedium: "Medium or above",
    fusedLevelHigh: "High or above",
    recall: "Scams caught",
    falseAlarms: "False alarms",
    overall: "All languages",
    thresholds: "Active thresholds",
    reliabilityTitle: "Calibration of the text classifier",
    reliabilityIntro: "Messages are grouped by the predicted probability that they are a scam. If the classifier is well calibrated, the share that really were scams matches the prediction and the points sit on the diagonal. The corpus is about half scams, so the share in each group is higher than in real traffic, where most messages are harmless.",
    axisPredicted: "Predicted probability of a scam (%)",
    axisObserved: "Share that were scams (%)",
    seriesModel: "Classifier",
    seriesIdeal: "Perfect calibration",
    binCount: "Messages in group",
    tableCaption: "Calibration groups",
    range: "Predicted range",
    noCalibration: "This model's evaluation file has no calibration data.",
    faTitle: "False alarms by language, Medium or above",
    faEmpty: "False-alarm rates by language are not in this evaluation.",
    axisLanguage: "Language",
    faAxis: "Harmless messages shown as Medium or above (%)",
    chartLoading: "Loading chart",
    showTable: "Show as a table",
    colSystem: "System",
    colPrecision: "Precision",
    colRecall: "Recall",
    examples: "examples",
    campaigns: "campaigns",
    active: "in use",
    unavailable: "Model information is not available.",
  },
  ui: {
    skip: "Skip to content",
    theme: "Theme",
    light: "Light",
    dark: "Dark",
    language: "Language",
    mainNav: "Main",
    recent: "Recent checks on this device"
  },
  sev: {
    info: "Info",
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical",
    resolved: "Resolved"
  },
  method: {
    title: "How a check works",
    intro: "Every message goes through the same five steps. A link is read as text; the page behind it is never opened.",
    steps: [
      [
        "Clean the text",
        "Unicode is normalised. Invisible and direction-changing characters are removed and counted. Latin letters hidden inside Cyrillic words are mapped back to Cyrillic, and words typed with spaces between the letters are joined. Each change is reported as a hidden-character signal."
      ],
      [
        "Identify the language",
        "Each word is scored as Kazakh, Russian or English, so a message that mixes languages is handled word by word. The report shows the share of each language."
      ],
      [
        "Match tactic phrases",
        "Hand-written patterns in each language look for requests for codes or card data, transfers to a \"safe account\", advance fees, pressure and secrecy. Each match is marked in the text and linked to a MITRE ATT&CK technique where one fits."
      ],
      [
        "Read the links",
        "Each link is parsed without being fetched. The analyser looks for look-alike and mixed-script domains, bank names in subdomains, shorteners, raw IP addresses and file types that install software."
      ],
      [
        "Score the wording",
        "A calibrated text classifier, trained on a synthetic corpus written for this project, estimates how closely the message follows each scam pattern."
      ]
    ] as [string, string][],
    fusionTitle: "How the parts become one level",
    fusionText: "The tactic score and the classifier are blended, then combined with the link and hidden-character scores, so any strong signal raises the result:",
    thresholdsText: "The risk level comes from three thresholds fitted on training data only. They aim at about 10% false alarms for Medium, 3% for High and 1% for Critical.",
    current: "Current values",
    noValues: "The current values could not be loaded.",
    limitsTitle: "What it cannot do",
    limits: [
      "The classifier learned from synthetic messages. Real scams change their wording, and new wording can slip through.",
      "No native speaker has reviewed the Kazakh and Russian training text or the interface wording.",
      "A Low result does not mean a message is safe. It means none of the known signals were found.",
      "Links are not opened, so a normal-looking link to a hacked site is not caught."
    ]
  },
  privacy: {
    title: "Privacy",
    intro: "What the service keeps when you run a check, where, and for how long.",
    sections: [
      [
        "Not kept anywhere",
        [
          "The text of the message you paste and the full address of any link. Both are analysed in memory and dropped once the result is sent.",
          "The page behind a link. The service never fetches it."
        ]
      ],
      [
        "Kept on the server for 30 days",
        [
          "A keyed hash (HMAC-SHA256) of the cleaned text. It lets repeat submissions be counted, but the text cannot be read back from it.",
          "The result: pattern, risk level, score, indicator codes, the registered domain of each link and the model version.",
          "Your answer if you press a feedback button. The audit log records that feedback was sent, with a pseudonym of the IP address, and keeps that record for 365 days."
        ]
      ],
      [
        "Kept for one minute",
        [
          "A keyed pseudonym of your IP address, used only to limit how many checks one address can run per minute."
        ]
      ],
      [
        "Kept in your browser",
        [
          "A history of your checks with result summaries only, never the text. You can clear it on the history page.",
          "Your theme and language choices, in cookies that hold nothing else."
        ]
      ],
      [
        "If you sign in",
        [
          "The service stores a keyed hash of your sign-in token with your account, the sign-in time, the time of last use and the expiry, 8 hours later. The token sits in a cookie that page scripts cannot read.",
          "Sign-in, failed sign-in and sign-out are written to the audit log, which is kept for 365 days. It holds a pseudonym of the IP address, not the address itself."
        ]
      ]
    ] as [string, string[]][],
    contact: "The service is an independent project by one author. It is not a government service and is not affiliated with any bank or authority."
  },
  auth: {
    signinTitle: "Sign in",
    signinIntro: "For analysts and administrators. Sign in with the API key you were given. The key is exchanged for a sign-in that lasts 8 hours, and the key itself is not kept in your browser.",
    keyLabel: "API key",
    keyHint: "Starts with qs_",
    submit: "Sign in",
    errInvalid: "This key was not accepted. Check it, or ask an administrator for a new one.",
    errRate: "Too many attempts from this address. Wait a minute and try again.",
    errUnavailable: "The sign-in service is not reachable right now.",
    expired: "Your sign-in has ended. Sign in again.",
    accountTitle: "Account",
    accountIntro: "You are signed in. This page shows the account and when the sign-in ends.",
    email: "E-mail",
    role: "Role",
    roles: {
      admin: "Administrator",
      analyst: "Analyst",
      member: "Member"
    },
    expires: "Sign-in ends",
    signout: "Sign out",
    signedOut: "You are signed out.",
    forbidden: "Your role does not give access to this page."
  },
  footer: { source: "Source code and documentation", privacy: "Privacy: message text is processed in memory and not stored." },
};

type Dict = typeof en;

const ru: Dict = {
  langName: "Русский",
  nav: { scan: "Проверка", history: "История", learn: "Справка", method: "Метод", model: "Модель", privacy: "Приватность", signin: "Вход", account: "Аккаунт" },
  tagline: "Проверяет сообщения и ссылки на казахском, русском и английском языках на фишинг и мошенничество.",
  disclaimer:
    "Независимый проект. Не является государственным сервисом и не связан с банками или органами, упомянутыми здесь.",
  scan: {
    title: "Проверить сообщение",
    tabMessage: "Сообщение",
    tabUrl: "Ссылка",
    messageLabel: "Вставьте полученное сообщение",
    messageHint: "СМС, WhatsApp, Telegram, почта. Текст анализируется и не сохраняется.",
    urlLabel: "Вставьте ссылку",
    urlHint: "Мы читаем только адрес. Страница не открывается.",
    submit: "Проверить",
    checking: "Проверяем…",
    clear: "Очистить",
    chars: "символов",
    example: "Пример",
  },
  report: {
    heading: "Оценка",
    risk: "Риск",
    category: "Схема",
    score: "Оценка риска",
    scoreNote: "Ранжирует риск по признакам ниже. Это не вероятность того, что сообщение мошенническое.",
    confidence: "Уверенность модели",
    confidenceNote: "Насколько модель уверена в схеме на данных, похожих на обучающие.",
    language: "Язык",
    evidence: "Признаки в тексте",
    evidenceNone: "Известных фраз-уловок в тексте не найдено.",
    signals: "Сигналы",
    links: "Ссылки",
    noLinks: "Ссылок нет.",
    breakdown: "Из чего сложилась оценка",
    whatToDo: "Что делать",
    limits: "Ограничения проверки",
    source: "Источник",
    sources: { rule: "правило", url: "ссылка", normalization: "скрытые символы", threat_intel: "список угроз", model: "модель" },
    severity: "Уровень",
    weight: "Вес",
    finding: "Признак",
    host: "Хост",
    official: "В нашем списке официальных доменов",
    imitates: "Имитирует",
    modelVersion: "Модель",
    rulesOnly: "только правила и проверка ссылок",
    feedbackQ: "Оценка верна?",
    feedbackRight: "Да",
    feedbackFP: "Нет, это безопасно",
    feedbackFN: "Нет, это мошенничество",
    feedbackThanks: "Спасибо. Ваш ответ помогает измерять ошибки.",
    feedbackError: "Не удалось отправить отзыв.",
  },
  components: { text: "Текст (модель + уловки)", tactic_rules: "Фразы-уловки", url: "Ссылки", obfuscation: "Скрытые символы", model_p_non_benign: "Модель: не безобидное" },
  risk: { low: "Низкий", medium: "Средний", high: "Высокий", critical: "Критический" },
  categories: {
    benign: "Признаков мошенничества нет",
    phishing: "Фишинговая ссылка",
    credential_harvesting: "Выманивание кодов и паролей",
    financial_fraud: "Денежная афера",
    impersonation: "Выдача себя за другого",
    fake_job: "Фальшивая вакансия",
    fake_scholarship: "Фальшивый грант или стипендия",
    malicious_attachment: "Опасный файл или приложение",
    social_engineering: "Манипуляция",
    unknown: "Недостаточно данных",
  },
  langs: { kk: "Казахский", ru: "Русский", en: "Английский", mixed: "Смешанный", unknown: "Не определён", "n/a": "Проверка ссылки (без текста)" },
  errors: {
    generic: "Что-то пошло не так. Попробуйте ещё раз.",
    rate: "Слишком много проверок за минуту. Подождите немного и попробуйте снова.",
    tooLong: "Текст слишком длинный (не более 20 000 символов).",
    unavailable: "Сервис анализа сейчас недоступен.",
    invalid: "Эти данные не удалось проверить. Проверьте их и попробуйте снова.",
  },
  history: {
    title: "История",
    note: "Хранится только в этом браузере. На сервере мы не храним текст сообщений; здесь сводка результата, а не сообщение.",
    empty: "Пока пусто. Здесь появятся результаты проверок из этого браузера.",
    clear: "Очистить историю",
    when: "Когда",
    what: "Тип",
    result: "Результат",
  },
  learn: { title: "Как устроены эти схемы" },
  model: {
    title: "Оценка модели",
    intro: "Все числа на этой странице взяты из файла оценки, опубликованного вместе с активной моделью.",
    warningTitle: "Прочтите, прежде чем цитировать эти числа",
    warningText: "Синтетические данные. Эти числа не отражают качество работы на реальных сообщениях.",
    protocolText: "Пять блоков, разделённых по шаблонам: в каждом тестовом блоке только шаблоны, которых модель не видела. Вес объединения и пороги выбираются внутри каждого обучающего блока.",
    colEce: "ECE (по предсказанному классу)",
    systems: "Сравнение систем",
    protocol: "Протокол",
    data: "Обучающие данные",
    confusion: "Матрица ошибок основной системы (суммарно по тестовым фолдам)",
    predicted: "Предсказано",
    actual: "На самом деле",
    perLang: "Бинарная F1 по языкам",
    fusedTitle: "Что видит пользователь: итоговый уровень риска",
    fusedIntro: "Каждое отложенное сообщение прошло через весь конвейер с моделью своего фолда. Ложная тревога: безобидное сообщение на этом уровне или выше. Пороги выбраны только на обучающих фолдах.",
    fusedLevelMedium: "Средний и выше",
    fusedLevelHigh: "Высокий и выше",
    recall: "Найдено мошеннических сообщений",
    falseAlarms: "Ложные тревоги",
    overall: "Все языки",
    thresholds: "Действующие пороги",
    reliabilityTitle: "Калибровка текстового классификатора",
    reliabilityIntro: "Сообщения сгруппированы по предсказанной вероятности мошенничества. Если классификатор хорошо откалиброван, доля действительно мошеннических сообщений совпадает с предсказанием и точки лежат на диагонали. Корпус примерно наполовину состоит из мошеннических сообщений, поэтому их доля в каждой группе выше, чем в реальном потоке, где большинство сообщений безобидны.",
    axisPredicted: "Предсказанная вероятность мошенничества (%)",
    axisObserved: "Доля мошеннических (%)",
    seriesModel: "Классификатор",
    seriesIdeal: "Идеальная калибровка",
    binCount: "Сообщений в группе",
    tableCaption: "Группы калибровки",
    range: "Диапазон предсказания",
    noCalibration: "В файле оценки этой модели нет данных о калибровке.",
    faTitle: "Ложные тревоги по языкам, средний уровень и выше",
    faEmpty: "В этой оценке нет данных о ложных тревогах по языкам.",
    axisLanguage: "Язык",
    faAxis: "Безобидные сообщения со средним уровнем и выше (%)",
    chartLoading: "Загрузка графика",
    showTable: "Показать таблицей",
    colSystem: "Система",
    colPrecision: "Точность",
    colRecall: "Полнота",
    examples: "примеров",
    campaigns: "кампаний",
    active: "используется",
    unavailable: "Информация о модели недоступна.",
  },
  ui: {
    skip: "Перейти к содержанию",
    theme: "Тема",
    light: "Светлая",
    dark: "Тёмная",
    language: "Язык",
    mainNav: "Основное меню",
    recent: "Недавние проверки на этом устройстве"
  },
  sev: {
    info: "Информация",
    low: "Низкий",
    medium: "Средний",
    high: "Высокий",
    critical: "Критический",
    resolved: "Решено"
  },
  method: {
    title: "Как устроена проверка",
    intro: "Каждое сообщение проходит одни и те же пять шагов. Ссылка читается как текст, страница по ней не открывается.",
    steps: [
      [
        "Очистка текста",
        "Текст приводится к единой форме Unicode. Невидимые символы и символы смены направления удаляются и подсчитываются. Латинские буквы внутри кириллических слов заменяются обратно на кириллицу, а слова, набранные по буквам через пробел, склеиваются. Каждое такое изменение попадает в отчёт как сигнал скрытых символов."
      ],
      [
        "Определение языка",
        "Каждое слово оценивается как казахское, русское или английское, поэтому сообщение на смеси языков разбирается по словам. В отчёте указана доля каждого языка."
      ],
      [
        "Поиск фраз-уловок",
        "Составленные вручную шаблоны для каждого языка ищут просьбы назвать код или данные карты, перевести деньги на \"безопасный счёт\", заплатить вперёд, а также давление и требование тайны. Каждое совпадение отмечается в тексте и, где это уместно, связывается с техникой MITRE ATT&CK."
      ],
      [
        "Разбор ссылок",
        "Каждая ссылка разбирается без загрузки страницы. Анализатор ищет похожие домены и домены со смесью алфавитов, названия банков в поддоменах, сокращатели ссылок, голые IP-адреса и файлы, которые устанавливают программы."
      ],
      [
        "Оценка формулировок",
        "Откалиброванный текстовый классификатор, обученный на синтетическом корпусе, составленном для этого проекта, оценивает, насколько сообщение похоже на каждую из мошеннических схем."
      ]
    ],
    fusionTitle: "Как части складываются в один уровень",
    fusionText: "Оценка уловок смешивается с оценкой классификатора, а затем объединяется с оценками ссылок и скрытых символов, так что любой сильный сигнал повышает результат:",
    thresholdsText: "Уровень риска определяют три порога, подобранные только на обучающих данных. Они рассчитаны примерно на 10% ложных тревог для среднего уровня, 3% для высокого и 1% для критического.",
    current: "Текущие значения",
    noValues: "Текущие значения не удалось загрузить.",
    limitsTitle: "Чего проверка не умеет",
    limits: [
      "Классификатор обучен на синтетических сообщениях. Настоящие мошенники меняют формулировки, и новые формулировки могут остаться незамеченными.",
      "Казахские и русские обучающие тексты и формулировки интерфейса не проверял носитель языка.",
      "Низкий уровень не значит, что сообщение безопасно. Он значит, что ни один из известных признаков не найден.",
      "Ссылки не открываются, поэтому обычная с виду ссылка на взломанный сайт не будет замечена."
    ]
  },
  privacy: {
    title: "Приватность",
    intro: "Что сервис сохраняет при проверке, где и как долго.",
    sections: [
      [
        "Не сохраняется нигде",
        [
          "Текст вставленного сообщения и полный адрес ссылки. Они анализируются в памяти и удаляются сразу после отправки результата.",
          "Страница по ссылке. Сервис её не загружает."
        ]
      ],
      [
        "Хранится на сервере 30 дней",
        [
          "Хеш с ключом (HMAC-SHA256) очищенного текста. По нему можно посчитать повторные отправки, но восстановить текст нельзя.",
          "Результат: схема, уровень и оценка риска, коды признаков, регистрируемый домен каждой ссылки и версия модели.",
          "Ваш ответ, если вы нажали кнопку отзыва. В журнал аудита записывается сам факт отзыва с псевдонимом IP-адреса, и эта запись хранится 365 дней."
        ]
      ],
      [
        "Хранится одну минуту",
        [
          "Псевдоним вашего IP-адреса, вычисленный с ключом. Он нужен только для того, чтобы ограничить число проверок с одного адреса в минуту."
        ]
      ],
      [
        "Хранится в вашем браузере",
        [
          "История проверок: только сводка результата, без текста. Её можно очистить на странице истории.",
          "Выбранные тема и язык, в файлах cookie, которые больше ничего не содержат."
        ]
      ],
      [
        "Если вы вошли в систему",
        [
          "Сервис хранит хеш токена входа с ключом вместе с аккаунтом, временем входа, временем последнего обращения и окончанием входа через 8 часов. Сам токен лежит в cookie, недоступной скриптам страницы.",
          "Вход, неудачная попытка входа и выход записываются в журнал аудита, который хранится 365 дней. В нём записан псевдоним IP-адреса, а не сам адрес."
        ]
      ]
    ],
    contact: "Сервис создан одним автором как независимый проект. Это не государственный сервис, и он не связан ни с одним банком или органом власти."
  },
  auth: {
    signinTitle: "Вход",
    signinIntro: "Для аналитиков и администраторов. Войдите с API-ключом, который вам выдали. Ключ обменивается на сеанс входа сроком 8 часов, а сам ключ в браузере не хранится.",
    keyLabel: "API-ключ",
    keyHint: "Начинается с qs_",
    submit: "Войти",
    errInvalid: "Ключ не принят. Проверьте его или попросите у администратора новый.",
    errRate: "Слишком много попыток с этого адреса. Подождите минуту и повторите.",
    errUnavailable: "Сервис входа сейчас недоступен.",
    expired: "Срок входа истёк. Войдите снова.",
    accountTitle: "Аккаунт",
    accountIntro: "Вы вошли в систему. Здесь указаны аккаунт и время окончания входа.",
    email: "Эл. почта",
    role: "Роль",
    roles: {
      admin: "Администратор",
      analyst: "Аналитик",
      member: "Участник"
    },
    expires: "Вход действует до",
    signout: "Выйти",
    signedOut: "Вы вышли из системы.",
    forbidden: "Ваша роль не даёт доступа к этой странице."
  },
  footer: { source: "Исходный код и документация", privacy: "Приватность: текст сообщения обрабатывается в памяти и не сохраняется." },
};

const kk: Dict = {
  langName: "Қазақша",
  nav: { scan: "Тексеру", history: "Тарих", learn: "Анықтама", method: "Әдіс", model: "Модель", privacy: "Құпиялылық", signin: "Кіру", account: "Аккаунт" },
  tagline: "Қазақ, орыс және ағылшын тілдеріндегі хабарламалар мен сілтемелерді фишинг пен алаяқтыққа тексереді.",
  disclaimer:
    "Тәуелсіз жоба. Мемлекеттік қызмет емес және мұнда аталған банктермен не органдармен байланысы жоқ.",
  scan: {
    title: "Хабарламаны тексеру",
    tabMessage: "Хабарлама",
    tabUrl: "Сілтеме",
    messageLabel: "Алған хабарламаңызды қойыңыз",
    messageHint: "SMS, WhatsApp, Telegram, пошта. Мәтін талданады, бірақ сақталмайды.",
    urlLabel: "Сілтемені қойыңыз",
    urlHint: "Біз тек мекенжайды оқимыз. Бет ашылмайды.",
    submit: "Тексеру",
    checking: "Тексерілуде…",
    clear: "Тазалау",
    chars: "таңба",
    example: "Мысал",
  },
  report: {
    heading: "Бағалау",
    risk: "Қауіп",
    category: "Үлгі",
    score: "Қауіп бағасы",
    scoreNote: "Төмендегі белгілер бойынша қауіпті саралайды. Бұл алаяқтық болу ықтималдығы емес.",
    confidence: "Модель сенімділігі",
    confidenceNote: "Оқыту деректеріне ұқсас деректерде модельдің үлгіге қаншалықты сенімді екені.",
    language: "Анықталған тіл",
    evidence: "Мәтіндегі белгілер",
    evidenceNone: "Мәтінде белгілі айла-тәсіл тіркестері табылмады.",
    signals: "Сигналдар",
    links: "Сілтемелер",
    noLinks: "Сілтеме жоқ.",
    breakdown: "Баға қалай құралды",
    whatToDo: "Не істеу керек",
    limits: "Тексерудің шектеулері",
    source: "Дереккөз",
    sources: { rule: "ереже", url: "сілтеме", normalization: "жасырын таңбалар", threat_intel: "қауіп тізімі", model: "модель" },
    severity: "Деңгей",
    weight: "Салмақ",
    finding: "Белгі",
    host: "Хост",
    official: "Ресми домендер тізімімізде бар:",
    imitates: "Еліктейді:",
    modelVersion: "Модель",
    rulesOnly: "тек ережелер мен сілтеме тексеруі",
    feedbackQ: "Бағалау дұрыс па?",
    feedbackRight: "Иә",
    feedbackFP: "Жоқ, бұл қауіпсіз",
    feedbackFN: "Жоқ, бұл алаяқтық",
    feedbackThanks: "Рақмет. Жауабыңыз қателерді өлшеуге көмектеседі.",
    feedbackError: "Пікір жіберілмеді.",
  },
  components: { text: "Мәтін (модель + айла)", tactic_rules: "Айла тіркестері", url: "Сілтемелер", obfuscation: "Жасырын таңбалар", model_p_non_benign: "Модель: қауіпсіз емес" },
  risk: { low: "Төмен", medium: "Орташа", high: "Жоғары", critical: "Өте жоғары" },
  categories: {
    benign: "Алаяқтық белгісі жоқ",
    phishing: "Фишингтік сілтеме",
    credential_harvesting: "Код пен құпия сөзді сұрау",
    financial_fraud: "Ақша алаяқтығы",
    impersonation: "Біреудің атын жамылу",
    fake_job: "Жалған жұмыс ұсынысы",
    fake_scholarship: "Жалған грант не шәкіртақы",
    malicious_attachment: "Қауіпті файл не қосымша",
    social_engineering: "Манипуляция",
    unknown: "Бағалауға дерек жеткіліксіз",
  },
  langs: { kk: "Қазақша", ru: "Орысша", en: "Ағылшынша", mixed: "Аралас", unknown: "Анықталмады", "n/a": "Сілтеме тексеру (мәтінсіз)" },
  errors: {
    generic: "Қате шықты. Қайталап көріңіз.",
    rate: "Бір минут ішінде тексеру саны тым көп. Сәл күтіп, қайталаңыз.",
    tooLong: "Мәтін тым ұзын (ең көбі 20 000 таңба).",
    unavailable: "Талдау қызметі қазір қолжетімсіз.",
    invalid: "Бұл мәтінді тексеру мүмкін болмады. Оны қарап шығып, қайталаңыз.",
  },
  history: {
    title: "Тарих",
    note: "Тек осы браузерде сақталады. Серверде хабарлама мәтінін сақтамаймыз; мұнда хабарламаның өзі емес, тек нәтиже қорытындысы сақталады.",
    empty: "Әзірге бос. Осы браузерде жасалған тексерулер нәтижесі осында шығады.",
    clear: "Тарихты тазалау",
    when: "Қашан",
    what: "Түрі",
    result: "Нәтиже",
  },
  learn: { title: "Алаяқтар қалай әрекет етеді" },
  model: {
    title: "Модельді бағалау",
    intro: "Бұл беттегі барлық сандар белсенді модельмен бірге жарияланған бағалау файлынан алынған.",
    warningTitle: "Бұл сандарды келтірмес бұрын оқыңыз",
    warningText: "Синтетикалық деректер. Бұл сандар нақты хабарламалардағы жұмыс сапасын көрсетпейді.",
    protocolText: "Үлгілер бойынша бөлінген бес бөлік: әр тест бөлігінде модель көрмеген үлгілер ғана бар. Біріктіру салмағы мен шектер әр оқыту бөлігінің ішінде таңдалады.",
    colEce: "ECE (болжанған класс бойынша)",
    systems: "Жүйелерді салыстыру",
    protocol: "Хаттама",
    data: "Оқыту деректері",
    confusion: "Негізгі жүйенің қате матрицасы (тест бөліктері бойынша жиынтық)",
    predicted: "Болжам",
    actual: "Шын мәні",
    perLang: "Тіл бойынша бинарлық F1",
    fusedTitle: "Пайдаланушы көретіні: қорытынды қауіп деңгейі",
    fusedIntro: "Әр сыналған хабарлама өз бөлігінің моделімен толық тізбектен өтті. Жалған дабыл: осы деңгейде немесе одан жоғары көрсетілген зиянсыз хабарлама. Шектер тек оқыту бөліктерінде таңдалды.",
    fusedLevelMedium: "Орташа және одан жоғары",
    fusedLevelHigh: "Жоғары және одан жоғары",
    recall: "Табылған алаяқтық",
    falseAlarms: "Жалған дабылдар",
    overall: "Барлық тілдер",
    thresholds: "Қолданыстағы шектер",
    reliabilityTitle: "Мәтіндік классификатордың калибрленуі",
    reliabilityIntro: "Хабарламалар алаяқтық болуының болжамды ықтималдығы бойынша топтастырылған. Классификатор жақсы калибрленсе, шын мәнінде алаяқтық болған хабарламалардың үлесі болжаммен сәйкес келеді де, нүктелер диагональда жатады. Корпустың жартысына жуығы алаяқтық хабарламалар, сондықтан әр топтағы үлес хабарламалардың көбі зиянсыз болатын нақты ағындағыдан жоғары.",
    axisPredicted: "Алаяқтықтың болжамды ықтималдығы (%)",
    axisObserved: "Алаяқтық болып шыққан үлес (%)",
    seriesModel: "Классификатор",
    seriesIdeal: "Мінсіз калибрлеу",
    binCount: "Топтағы хабарлама саны",
    tableCaption: "Калибрлеу топтары",
    range: "Болжам аралығы",
    noCalibration: "Бұл модельдің бағалау файлында калибрлеу деректері жоқ.",
    faTitle: "Тілдер бойынша жалған дабылдар, орташа немесе одан жоғары",
    faEmpty: "Бұл бағалауда тілдер бойынша жалған дабыл көрсеткіштері жоқ.",
    axisLanguage: "Тіл",
    faAxis: "Орташа немесе одан жоғары деп көрсетілген зиянсыз хабарламалар (%)",
    chartLoading: "График жүктелуде",
    showTable: "Кесте түрінде көрсету",
    colSystem: "Жүйе",
    colPrecision: "Дәлдік",
    colRecall: "Толықтық",
    examples: "мысал",
    campaigns: "науқан",
    active: "қолданыста",
    unavailable: "Модель туралы ақпарат қолжетімсіз.",
  },
  ui: {
    skip: "Негізгі мазмұнға өту",
    theme: "Көрініс",
    light: "Ашық",
    dark: "Қараңғы",
    language: "Тіл",
    mainNav: "Негізгі мәзір",
    recent: "Осы құрылғыдағы соңғы тексерулер"
  },
  sev: {
    info: "Ақпарат",
    low: "Төмен",
    medium: "Орташа",
    high: "Жоғары",
    critical: "Өте жоғары",
    resolved: "Шешілді"
  },
  method: {
    title: "Тексеру қалай жүреді",
    intro: "Әр хабарлама бірдей бес қадамнан өтеді. Сілтеме мәтін ретінде оқылады, ол апаратын бет ашылмайды.",
    steps: [
      [
        "Мәтінді тазалау",
        "Мәтін Unicode-тың бірыңғай түріне келтіріледі. Көрінбейтін және бағыт өзгертетін таңбалар алынып тасталады әрі саналады. Кирилл сөздерінің ішіндегі латын әріптері кириллге қайтарылады, ал әріптері бос орынмен бөлініп терілген сөздер біріктіріледі. Әр осындай өзгеріс есепте жасырын таңба белгісі ретінде көрсетіледі."
      ],
      [
        "Тілді анықтау",
        "Әр сөз қазақша, орысша не ағылшынша деп бағаланады, сондықтан бірнеше тіл араласқан хабарлама сөзбе-сөз талданады. Есепте әр тілдің үлесі көрсетіледі."
      ],
      [
        "Айла тіркестерін іздеу",
        "Әр тілге қолмен жазылған үлгілер код не карта деректерін сұрауды, ақшаны \"қауіпсіз шотқа\" аударуды, алдын ала төлемді, қысым мен құпия сақтау талабын іздейді. Әр сәйкестік мәтінде белгіленеді және орынды жерде MITRE ATT&CK техникасымен байланыстырылады."
      ],
      [
        "Сілтемелерді оқу",
        "Әр сілтеме бетін жүктемей талданады. Талдағыш ұқсас домендерді, әліпбилері араласқан домендерді, субдомендегі банк атауларын, қысқартқыштарды, жалаң IP мекенжайларды және бағдарлама орнататын файлдарды іздейді."
      ],
      [
        "Сөз саптауын бағалау",
        "Осы жобаға арнап жазылған синтетикалық корпуста оқытылған калибрленген мәтіндік классификатор хабарламаның әр алаяқтық үлгісіне қаншалықты сәйкес келетінін бағалайды."
      ]
    ],
    fusionTitle: "Бөліктер бір деңгейге қалай біріктіріледі",
    fusionText: "Айла бағасы классификатор бағасымен араластырылады, содан кейін сілтеме мен жасырын таңба бағаларымен біріктіріледі. Осылайша кез келген күшті белгі нәтижені көтереді:",
    thresholdsText: "Қауіп деңгейін тек оқыту деректерінде таңдалған үш шек анықтайды. Олар орташа деңгейде шамамен 10%, жоғары деңгейде 3%, өте жоғары деңгейде 1% жалған дабылға есептелген.",
    current: "Қазіргі мәндер",
    noValues: "Қазіргі мәндерді жүктеу мүмкін болмады.",
    limitsTitle: "Тексеру не істей алмайды",
    limits: [
      "Классификатор синтетикалық хабарламалардан үйренді. Нағыз алаяқтар сөз саптауын өзгертеді, ал жаңа сөз саптауы байқалмай қалуы мүмкін.",
      "Қазақша және орысша оқыту мәтіндерін әрі интерфейс мәтінін ана тілінде сөйлейтін адам тексерген жоқ.",
      "Төмен деңгей хабарлама қауіпсіз дегенді білдірмейді. Ол белгілі белгілердің ешқайсысы табылмағанын білдіреді.",
      "Сілтемелер ашылмайды, сондықтан бұзылған сайтқа апаратын қалыпты көрінетін сілтеме анықталмайды."
    ]
  },
  privacy: {
    title: "Құпиялылық",
    intro: "Тексеру кезінде сервис нені, қайда және қанша уақыт сақтайды.",
    sections: [
      [
        "Еш жерде сақталмайды",
        [
          "Сіз қойған хабарлама мәтіні мен сілтеменің толық мекенжайы. Олар жадта талданады да, нәтиже жіберілген соң өшіріледі.",
          "Сілтеме апаратын бет. Сервис оны жүктемейді."
        ]
      ],
      [
        "Серверде 30 күн сақталады",
        [
          "Тазаланған мәтіннің кілтпен есептелген хеші (HMAC-SHA256). Ол қайта жіберілген хабарламаларды санауға мүмкіндік береді, бірақ одан мәтінді қалпына келтіру мүмкін емес.",
          "Нәтиже: үлгі, қауіп деңгейі мен бағасы, белгі кодтары, әр сілтеменің тіркелген домені және модель нұсқасы.",
          "Пікір батырмасын бассаңыз, сіздің жауабыңыз. Аудит журналына пікір жіберілгені IP мекенжайдың бүркеншік атымен жазылады, бұл жазба 365 күн сақталады."
        ]
      ],
      [
        "Бір минут сақталады",
        [
          "IP мекенжайыңыздың кілтпен жасалған бүркеншік аты. Ол тек бір мекенжайдан минутына жасалатын тексеру санын шектеу үшін қолданылады."
        ]
      ],
      [
        "Браузеріңізде сақталады",
        [
          "Тексерулер тарихы: мәтінсіз, тек нәтиже қорытындысы. Оны тарих бетінде тазалауға болады.",
          "Таңдаған көрініс пен тіл. Олар басқа ештеңе сақталмайтын cookie файлдарында тұрады."
        ]
      ],
      [
        "Жүйеге кірсеңіз",
        [
          "Сервис кіру токенінің кілтпен есептелген хешін аккаунтпен, кіру уақытымен, соңғы пайдалану уақытымен және 8 сағаттан кейін келетін аяқталу уақытымен бірге сақтайды. Токеннің өзі бет скрипттері оқи алмайтын cookie файлында тұрады.",
          "Кіру, сәтсіз кіру әрекеті және шығу аудит журналына жазылады, ол 365 күн сақталады. Онда IP мекенжайдың өзі емес, бүркеншік аты жазылады."
        ]
      ]
    ],
    contact: "Сервисті бір автор тәуелсіз жоба ретінде жасаған. Ол мемлекеттік қызмет емес және ешбір банкпен не мемлекеттік органмен байланысты емес."
  },
  auth: {
    signinTitle: "Кіру",
    signinIntro: "Талдаушылар мен әкімшілерге арналған. Өзіңізге берілген API кілтімен кіріңіз. Кілт 8 сағат жарамды сеансқа ауыстырылады, ал кілттің өзі браузерде сақталмайды.",
    keyLabel: "API кілті",
    keyHint: "qs_ деп басталады",
    submit: "Кіру",
    errInvalid: "Бұл кілт қабылданбады. Оны тексеріңіз немесе әкімшіден жаңасын сұраңыз.",
    errRate: "Бұл мекенжайдан әрекет тым көп. Бір минут күтіп, қайталаңыз.",
    errUnavailable: "Кіру қызметі қазір қолжетімсіз.",
    expired: "Кіру мерзімі аяқталды. Қайта кіріңіз.",
    accountTitle: "Аккаунт",
    accountIntro: "Сіз жүйеге кірдіңіз. Мұнда аккаунт пен кіру мерзімінің аяқталу уақыты көрсетілген.",
    email: "Эл. пошта",
    role: "Рөл",
    roles: {
      admin: "Әкімші",
      analyst: "Талдаушы",
      member: "Қатысушы"
    },
    expires: "Кіру мерзімі аяқталатын уақыт",
    signout: "Шығу",
    signedOut: "Жүйеден шықтыңыз.",
    forbidden: "Рөліңіз бұл бетке кіруге рұқсат бермейді."
  },
  footer: { source: "Бастапқы код және құжаттама", privacy: "Құпиялылық: хабарлама мәтіні жадта өңделеді және сақталмайды." },
};

export const DICTS: Record<Locale, Dict> = { kk, ru, en };
export type { Dict };
