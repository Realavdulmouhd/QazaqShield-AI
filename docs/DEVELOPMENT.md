# Development

## Requirements

Python 3.13, [uv](https://docs.astral.sh/uv/) 0.11, Node 22, PostgreSQL 16, Redis 7 (optional locally: the API falls back to in-process rate limiting).

## First run

```bash
make setup
```

```bash
createdb qazaqshield && createdb qazaqshield_test
```

```bash
make db && make train
```

```bash
make api
```

```bash
cd frontend && QS_API_URL=http://localhost:8000 npm run dev
```

Open http://localhost:3000. `/` opens Kazakh the first time and then the language the visitor last opened (cookie `qs_locale`).

To try the signed-in pages, issue a key and paste it on the sign-in page:

```bash
cd backend && uv run qazaqshield create-user --email analyst@qazaqshield.test --role analyst
```

An analyst or administrator lands on the account page with a link to the workspace at `/kk/workspace`. To fill it with demo rows outside Docker (`make demo-data` targets the Compose stack):

```bash
cd backend && uv run qazaqshield demo-data
```

The rows are marked demo, a banner says so on every workspace page, and `--clear` removes them. The command refuses when `QS_ENV=production`.

## Configuration

All backend settings use the `QS_` prefix; see `backend/src/qazaqshield/config.py` for the full list and defaults.

| Variable | Default | Notes |
| --- | --- | --- |
| `QS_ENV` | `development` | `production` enables the hash-key guard and refuses demo data |
| `QS_DATABASE_URL` | local dev URL | `postgresql+psycopg://…` |
| `QS_REDIS_URL` | unset | unset means per-process rate limits |
| `QS_HASH_KEY` | dev value | ≥32 chars; production refuses the dev value |
| `QS_MODEL_DIR` | `models/` at the repo root | `make train` creates it; git ignores it |
| `QS_MODEL_SHA256` | unset | pin the artifact hash in production |
| `QS_CORS_ORIGINS` | `["http://localhost:3000"]` | JSON list; the web app calls the API server-side, so browsers never need it |
| `QS_TRUSTED_PROXY_HOPS` | 0 | how many `X-Forwarded-For` hops to trust |
| `QS_SCAN_RETENTION_DAYS` | 30 | |
| `QS_CONTENT_KEY` | unset | 32 random bytes, base64. Unset means the keep box is refused and no text is stored |
| `QS_CONTENT_RETENTION_DAYS` | 30 | days before kept text is deleted |
| `QS_DOCS_ENABLED` | true | Swagger UI at `/docs`; turn off in production |
| `QS_RATE_LIMIT_SIGNIN_PER_MINUTE` | 10 | sign-in attempts per address per minute |

Web: `QS_API_URL`, `QS_TRUST_FORWARDED_FOR`.

## Layout

```
backend/src/qazaqshield/
  engine/    normalize, langid, rules, i18n, pipeline   (no I/O)
  urlintel/  extract, analyzer, netpolicy               (no I/O at request time)
  ml/        synthetic, features, train, registry
  services/  scans, auth, threat_intel, ratelimit, crypto   (DB and Redis live here)
  api/       routes, auth, schemas, deps, middleware, app     (thin)
  db/        models, session
frontend/
  app/[locale]/(public)/   checker, history, learn, method, model, privacy
  app/[locale]/(account)/  signin, account
  app/api/                 BFF routes: scan, feedback, auth/signin, auth/signout
  components/              Shell, Masthead, Report, Severity, charts/
  lib/                     i18n, api, auth, access, prefs, origin, contrast
  styles/app.css           design tokens and all styles
```

Rule of thumb: route handlers parse, authorize and call one service function. Detection code never touches the database.

## Adding a detection rule

1. Add a `Rule` in `engine/rules.py` with patterns for kk, ru and en, a weight, and an ATT&CK id from [ATTACK](ATTACK.md). A new id must be checked against MITRE's data and added to the lists in `tests/test_rules.py`, `tests/test_attack.py` and ATTACK.md.
2. Add indicator text in all three languages to `engine/i18n.py`.
3. Add positive **and** negative tests (negation, protective phrasing) to `tests/test_rules.py`.
4. Any change to `engine/rules.py` spends the sealed set: `test_ml` fails and training refuses to score it. Delete `ml/sealed_set.py` in the rule commit; training then publishes no sealed results and removes `docs/sealed-evaluation.json`. Write the next set as a new `ml/sealed_set.py`, with the new rules hash, in a later commit that changes no rule.
5. Retrain (`make train`) and update the numbers in MODEL_CARD.

## Style

`make lint` runs ruff (lint and format), mypy strict, bandit and `tsc`. Commits: imperative subject under 72 characters.
