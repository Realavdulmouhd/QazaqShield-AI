# QazaqShield AI

QazaqShield checks messages and links for phishing, fraud and social engineering in **Kazakh, Russian and English**, including mixed Kazakh-Russian text. For each check it returns a risk level, the evidence behind it, what to do next, and what the check could not see.

It is an independent project. It is not a government service and has no partnership with any bank, operator or authority named in its code or interface.

![The checker and a report, in Kazakh](docs/screenshots/report-kk-light-desktop.png)

## What this release contains

| Part | State |
| --- | --- |
| Language identification (kk / ru / en / mixed / unknown) | Built. Word-level evidence, no translation step. |
| Obfuscation handling (zero-width, bidi controls, mixed scripts, full-width, Latin look-alikes inside Cyrillic words, s p a c e d letters) | Built. |
| Tactic rules in three languages, mapped to MITRE ATT&CK techniques | Built. 19 tactic rules plus 1 protective rule, negation-aware. |
| Static URL analysis (IDN, homographs, look-alikes, shorteners, executables, userinfo tricks) | Built. Never opens the link. |
| Local threat-intelligence lookup | Built. An operator imports feeds; no third-party call at request time. There is no screen for it yet. |
| Text classifier (TF-IDF + rule features, calibrated logistic regression) | Built, **trained on synthetic data only**. See [MODEL_CARD](docs/MODEL_CARD.md). |
| FastAPI service on PostgreSQL; message text is not stored | Built. |
| Browser sign-in with an operator-issued API key; eight-hour token, server-checked on every page | Built. The signed-in area has the account page only. |
| Web client in Kazakh (default), Russian and English: checker, report, history on the device, Learn, Method, Model, Privacy | Built. Light and dark themes. |
| Brand: mark, wordmark, lockups, icons | Built. See [BRAND](docs/BRAND.md). |
| Signed-in workspace: cases, stored messages with consent, threat-intelligence view | Not built. Planned next; see [ROADMAP](docs/ROADMAP.md). |
| Active URL analysis (redirects, TLS, DNS) in an isolated worker | Not built. The egress policy module exists. |
| Transformer model, real labelled data | Not built. |

## Results on synthetic data

The corpus has 1747 synthetic messages from 157 templates. Every test fold holds only templates the model never saw. The figures below are for the risk level users see, computed by the same code the API runs, with thresholds chosen on training folds only. The rule wording, though, was tuned while reading false alarms on these same templates, so the false-alarm figures are optimistic:

| Level shown | Scams caught | Harmless messages flagged |
| --- | --- | --- |
| Medium or above | 0.96 | 0.098 (kk 0.097, ru 0.121, en 0.079, mixed 0.076) |
| High or above | 0.94 | 0.039 (kk 0.047, ru 0.070, en 0.005, mixed 0) |

The false alarms are uneven. One of the five folds flags 0.31 of its harmless messages at Medium or above (0.70 of the Russian ones), and 9 of the 78 harmless templates are flagged on more than half their copies: warnings that describe a scam, code and password-reset notices, library fines and a mixed-language message about documents. 60 templates are never flagged. None of these figures say anything about real traffic. Baselines, per-class results and caveats are in [MODEL_CARD](docs/MODEL_CARD.md); the raw figures are in [docs/evaluation.json](docs/evaluation.json).

## Quick start (Docker)

```bash
cp .env.example .env
```

Edit `.env` and set real values, then:

```bash
docker compose up -d --build --wait
```

Open http://localhost:3000. To sign in, issue a key and paste it on the sign-in page:

```bash
docker compose exec api qazaqshield create-user --email analyst@qazaqshield.test --role analyst
```

The API is internal to the Compose network; see [DEVELOPMENT](docs/DEVELOPMENT.md) to run it on the host with OpenAPI docs at `/docs`. Windows steps are in [DEPLOYMENT](docs/DEPLOYMENT.md).

## Repository

```
backend/    FastAPI service, engine, URL intelligence, ML training, Alembic migrations
frontend/   Next.js App Router client (custom CSS, no UI kit), brand assets in public/brand
docs/       Architecture, security, threat model, model and dataset cards, design, brand,
            ADRs, screenshots, evaluation.json (published metrics)

`make train` writes the corpus to data/ and the model to models/. Both folders are
git-ignored and rebuilt on demand.
```

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [Data governance](docs/DATA_GOVERNANCE.md) · [Model card](docs/MODEL_CARD.md) · [Dataset card](docs/DATASET_CARD.md) · [API](docs/API.md) · [Development](docs/DEVELOPMENT.md) · [Testing](docs/TESTING.md) · [Deployment](docs/DEPLOYMENT.md) · [Design](docs/DESIGN.md) · [Brand](docs/BRAND.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Licence

Code: Apache-2.0. Fonts: IBM Plex, SIL Open Font License 1.1 (bundled through `@fontsource`).
