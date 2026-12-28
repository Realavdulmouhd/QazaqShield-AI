# QazaqShield

QazaqShield checks messages and links for phishing, fraud and social engineering in **Kazakh, Russian and English**, including mixed Kazakh-Russian text. For each check it returns a risk level, the evidence behind it, what to do next, and what the check could not see.

It is an independent project. It is not a government service and has no partnership with any bank, operator or authority named in its code or interface.

![The analyst workspace overview with demo data, in English, dark theme](docs/screenshots/workspace-overview-en-dark-1280.png)

## What is built

| Part | State |
| --- | --- |
| Language identification (kk / ru / en / mixed / unknown) | Built. Word-level evidence, no translation step. |
| Obfuscation handling (zero-width, bidi controls, mixed scripts, full-width, Latin look-alikes inside Cyrillic words, s p a c e d letters) | Built. |
| Tactic rules in three languages, mapped to MITRE ATT&CK techniques | Built. 19 tactic rules plus 2 protective rules, negation-aware. Mapping checked against ATT&CK v20.2; see [ATTACK](docs/ATTACK.md). |
| Static URL analysis (IDN, homographs, look-alikes, shorteners, executables, userinfo tricks) | Built. Never opens the link. |
| Local threat list | Built. An operator imports it; nothing is fetched from outside feeds. |
| Text classifier (TF-IDF + rule features, calibrated logistic regression) | Built, **trained on synthetic data only**. See [MODEL_CARD](docs/MODEL_CARD.md). |
| Public web client in Kazakh (default), Russian and English: checker, report, history on the device, Learn, Method, Model, Privacy | Built. Light and dark themes. |
| Analyst workspace: overview, scans, cases, indicators with STIX 2.1 export, heuristic campaigns, ATT&CK Navigator layer, model and language pages, audit log, system health, settings | Built, for the analyst and admin roles. |
| Keeping a message for review | Built, off by default and refused unless the operator sets a content key. Encrypted, readable only on a linked case, audited, deleted after 30 days. See [DATA_GOVERNANCE](docs/DATA_GOVERNANCE.md). |
| Demo data | Built: `qazaqshield demo-data`, marked demo, refused in production. |
| Outside threat feeds, active URL analysis in an isolated worker, a transformer model, real labelled data | Not built. See [ROADMAP](docs/ROADMAP.md). |

## Results, on synthetic data only

The corpus has 1795 synthetic messages from 161 templates, all written for this project. Test folds hold only templates the model never saw.

| | Scams caught at Medium or above | Harmless messages flagged at Medium or above |
| --- | --- | --- |
| Cross-validation, all languages | 0.941 | 0.072 (kk 0.083, ru 0.093, en 0.065, mixed 0) |
| 56 templates written after the rules were frozen | 293 of 336 | 38 of 288 (kk 18 of 78, ru 13 of 70, en 7 of 71, mixed 0 of 69) |

On the later templates the shipped system catches 77 of 84 Kazakh, 79 of 84 Russian, 64 of 84 English and 73 of 84 mixed scam messages. Rules alone catch 168 of 336 and flag 31; the text classifier alone catches 247 and flags 12. In Kazakh (0.231) and Russian (0.186) it flags more harmless messages than the goal of 0.15, and in English it catches 0.762 of scams, below the goal of 0.85. The rule wording was tuned while reading false alarms on the training templates, so the cross-validated false-alarm rate is optimistic, and it varies from 0.011 to 0.231 between folds. One author wrote the rules and every template. None of these figures say anything about real traffic. The [technical report](docs/TECHNICAL_REPORT.md) explains the method and the results; the raw figures are in [docs/evaluation.json](docs/evaluation.json) and, for the sealed set, [docs/sealed-evaluation.json](docs/sealed-evaluation.json).

## Run it

Copy the settings file and put real values in it. To see the workspace filled in, also set `QS_ENV=development` and a `QS_CONTENT_KEY` there now (see [DEPLOYMENT](docs/DEPLOYMENT.md)); the API reads them when it starts.

```bash
cp .env.example .env
```

Start the stack:

```bash
docker compose up -d --build --wait
```

Issue a key for yourself and paste it on the sign-in page at http://localhost:3000:

```bash
docker compose exec api qazaqshield create-user --email analyst@qazaqshield.test --role analyst
```

Load the demo rows (refused while `QS_ENV=production`):

```bash
docker compose exec api qazaqshield demo-data
```

Stop it:

```bash
docker compose down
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

[Technical report](docs/TECHNICAL_REPORT.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) · [Data governance](docs/DATA_GOVERNANCE.md) · [Model card](docs/MODEL_CARD.md) · [Dataset card](docs/DATASET_CARD.md) · [API](docs/API.md) · [Development](docs/DEVELOPMENT.md) · [Testing](docs/TESTING.md) · [Deployment](docs/DEPLOYMENT.md) · [Design](docs/DESIGN.md) · [Brand](docs/BRAND.md) · [ATT&CK mapping](docs/ATTACK.md) · [Roadmap](docs/ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

## Citing

[CITATION.cff](CITATION.cff) has the citation details.

## Licence

Code: Apache-2.0. Fonts: IBM Plex, SIL Open Font License 1.1 (bundled through `@fontsource`).
