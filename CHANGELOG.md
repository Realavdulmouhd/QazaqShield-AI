# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow SemVer once a release is tagged.

## [Unreleased]

### Added

- Message assessment in Kazakh, Russian, English and mixed text: Unicode normalization against hidden-character and mixed-script tricks, repair of Latin look-alike letters inside Cyrillic words, joining of s p a c e d letters, word-level language identification, 19 tactic rules with negation guards, 2 protective rules (code notices and bank advice, a friend paying the reader back); a repayment sentence cancels only a card-number match, a code notice in any of the three languages cancels a secrecy match (two Russian notices that say "even bank staff" also cancel an authority match), and bank warnings cancel nothing, a calibrated hybrid classifier, a fused risk score whose weight and thresholds are fitted on inner folds and stored in the model manifest, evidence spans, advice and stated limits in three languages.
- Static URL analysis: IDN and homograph checks against a list of protected Kazakh and international brands, typosquats (with a list of real words that are not fakes), shorteners, IP hosts including short, octal and hex forms, risky paths and downloads. Findings come in kk, ru and en. URLs are never opened.
- Local threat-indicator table with CSV import and admin endpoints.
- REST API with API keys, roles, rate limits, cursor pagination, problem-details errors, OpenAPI. Database writes commit before the response; concurrent first scans and duplicate feedback are safe (409 for a second feedback).
- Browser sign-in: an API key is exchanged for an eight-hour token stored only as an HMAC, kept in an HttpOnly, Secure, SameSite=Strict cookie, checked by the server on every signed-in page, revoked on sign-out, rate-limited and audited.
- PostgreSQL schema with Alembic migrations that upgrade, downgrade and upgrade again; no message text stored without the sender's consent; retention purge for scans, kept messages, sign-ins and audit events.
- Brand: the QazaqShield mark and lockups for light and dark backgrounds, one-colour marks, app icons, favicon and link preview image, with clear space, minimum sizes, colours and misuses in `docs/BRAND.md`.
- Web client (kk/ru/en, Kazakh by default): checker, report with severity words and shapes and a risk scale drawn from the model thresholds, local history, Learn, Method, Model (calibration and false-alarm charts with data tables), Privacy, sign-in and account pages. Light and dark themes with measured contrast, light by default on public pages and dark in the signed-in area.
- Synthetic training corpus, campaign-grouped cross-validation against baselines, fused evaluation per language and per fold, a sealed set of 56 templates written after the rules were frozen, guarded by a hash of the rules file and scored once, with rules-only, model-only and fused counts per language, model card, `docs/evaluation.json` with all results and `docs/sealed-evaluation.json` with the sealed set's.
- ReDoS and timing tests: every rule pattern, language identification and URL extraction on 20,000-character hostile input, and every text field of the API.
- Docker images and Compose stack with non-root, hardened containers and health checks; CI with tests, migrations, e2e, accessibility and security scanning.
- Analyst workspace for analysts and administrators: overview, a filterable scans table, scan pages that keep observed evidence, model prediction and analyst conclusion apart, cases with status, severity, assignee, notes and timeline, indicators with STIX 2.1 export, heuristic campaign grouping, ATT&CK mapping with a Navigator layer, model performance and language pages, audit log, system health, own API keys, users and roles, header search, a collapsible sidebar and a phone drawer.
- "Keep this message for review": off by default; kept text is sealed with AES-256-GCM, readable only by analysts on a linked case, audited on every reading and deleted after 30 days.
- Demo data (`make demo-data`) from the synthetic corpus, marked demo, with a banner on every workspace page, refused in production.
- Documentation: architecture, security, threat model, data governance, API, development, deployment (including Windows with Docker Desktop), testing, design, brand, ATT&CK mapping, technical report, citation file, ADRs, screenshots.

### Changed

- The project is now QazaqShield, without "AI", with a new mark, lockups and palette. The light-theme critical colour is brighter (#c8102e) and stays apart from high.
- ATT&CK v20 revoked T1656 (Impersonation); impersonation rules now map to T1684.001.
- Creating an API key from a browser sign-in needs one of the user's current keys, and revoking a key revokes every key created from it.

### Fixed

- Bank code notices that say not to share the code stay Low in Kazakh, Russian and English.
- A friend asking for a card number to pay the reader back is no longer read as card theft, while a card number asked for with the CVV, the expiry or the date on the card, a PIN, a password, a code, message or confirmation from the bank, the banking app login, a photo or screenshot of the card or the digits on the back still is, anywhere in the message.
- Informal English code requests such as "read me the 6 digits you got", with missing apostrophes and "digits" for the code, now reach Medium or higher.
