# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow SemVer once a release is tagged.

## [Unreleased]

### Added

- Message assessment in Kazakh, Russian, English and mixed text: Unicode normalization against hidden-character and mixed-script tricks, repair of Latin look-alike letters inside Cyrillic words, joining of s p a c e d letters, word-level language identification, 19 tactic rules and 1 protective rule with negation guards, a calibrated hybrid classifier, a fused risk score whose weight and thresholds are fitted on inner folds and stored in the model manifest, evidence spans, advice and stated limits in three languages.
- Static URL analysis: IDN and homograph checks against a list of protected Kazakh and international brands, typosquats (with a list of real words that are not fakes), shorteners, IP hosts including short, octal and hex forms, risky paths and downloads. Findings come in kk, ru and en. URLs are never opened.
- Local threat-indicator table with CSV import and admin endpoints.
- REST API with API keys, roles, rate limits, cursor pagination, problem-details errors, OpenAPI. Database writes commit before the response; concurrent first scans and duplicate feedback are safe (409 for a second feedback).
- Browser sign-in: an API key is exchanged for an eight-hour token stored only as an HMAC, kept in an HttpOnly, Secure, SameSite=Strict cookie, checked by the server on every signed-in page, revoked on sign-out, rate-limited and audited.
- PostgreSQL schema with Alembic migrations that upgrade, downgrade and upgrade again; no message text stored; retention purge for scans, sign-ins and audit events.
- Brand: a shield-and-Q mark, wordmark, lockups in colour, dark and one-colour versions, app icons, favicon and link preview image, with construction and usage rules in `docs/BRAND.md`.
- Web client (kk/ru/en, Kazakh by default): checker, report with severity words and shapes and a risk scale drawn from the model thresholds, local history, Learn, Method, Model (calibration and false-alarm charts with data tables), Privacy, sign-in and account pages. Light and dark themes with measured contrast, light by default on public pages and dark in the signed-in area.
- Synthetic training corpus, campaign-grouped cross-validation against baselines, fused evaluation per language and per fold, model card and `docs/evaluation.json` with all results.
- ReDoS and timing tests: every rule pattern, language identification and URL extraction on 20,000-character hostile input, and every text field of the API.
- Docker images and Compose stack with non-root, hardened containers and health checks; CI with tests, migrations, e2e, accessibility and security scanning.
- Documentation: architecture, security, threat model, data governance, API, development, deployment (including Windows with Docker Desktop), testing, design, brand, ADRs, screenshots.
