# Testing

Results from the run on 2026-12-23, on Linux with Python 3.13, Node 22, PostgreSQL 16 and Redis 7, after `make train`:

| Suite | Command | Result |
| --- | --- | --- |
| Backend unit, API, DB, ML, language, security | `cd backend && uv run pytest --cov=qazaqshield` | 395 passed, 0 skipped, 86% line coverage |
| Same, with no trained model | the same, with `models/` absent | 354 passed, 41 skipped, 85% line coverage |
| Lint, format, types, static security | `make lint` | clean: ruff, ruff format, mypy strict on 36 files, bandit `-ll`, `tsc` |
| Dependency audit | `cd backend && uv run pip-audit --skip-editable`; `cd frontend && npm audit` | no known vulnerabilities |
| Migrations | `alembic upgrade head`, `check`, `downgrade base`, `upgrade head`, `check` on an empty database | each step succeeds; both checks report no new upgrade operations |
| Frontend unit | `cd frontend && npx vitest run` | 124 passed in 6 files |
| Production build | `cd frontend && npm run build` | succeeded |
| End-to-end and accessibility | see below | 56 passed against the Compose stack and an API-down web server |
| Compose | `docker compose up -d --wait` on a fresh volume | db, redis, api and web healthy in 20 s; migrate exited 0 |

The 41 skips without a model are the checks that need one: 22 ReDoS timings through the full pipeline, 16 pipeline checks and 3 ML artifact checks. Each prints `no trained model; run make train`.

Not run for this release: Trivy, gitleaks and CodeQL. They run in CI.

## Backend

Database tests need PostgreSQL. They use `QS_TEST_DATABASE_URL` (default `postgresql+psycopg://qazaqshield:devpass@localhost:5432/qazaqshield_test`), drop and recreate the schema with Alembic, and truncate between tests. Tests marked `db` are skipped with a clear reason if the database is down.

What the suites cover:

- Normalization and language: zero-width, bidi, full-width, mixed-script; kk/ru/en/mixed/unknown; Kazakh-specific letters; Russian loanwords inside Kazakh.
- Rules: each tactic in each language, plus negatives: negation ("никому не сообщайте код"), protective bank notices, words that merely contain a trigger stem, and wording close to a request that asks for nothing ("read the code of conduct"). Every tactic rule must cite an ATT&CK technique from a list checked against attack.mitre.org.
- URL analysis: punycode and Cyrillic homographs of protected brands, typosquats, lure subdomains, shorteners, IP and obfuscated-IP hosts, userinfo tricks, executable downloads, official domains, defanged input.
- Egress policy: private, loopback, link-local, CGNAT, multicast, IPv4-mapped IPv6, metadata addresses.
- Pipeline: empty and huge input, emoji, code-point spans, no-model mode. The scam sentences from the task reach Medium or above; the grant notice and four ordinary messages stay below High.
- ML: artifact hash check, tampered artifact, manifest path escape, grouped CV leaves no campaign on both sides.
- API: privacy (message text absent from every table after a scan and feedback), auth, roles, cross-user isolation, pagination, 413/415/422, rate limits, Redis outage, DB outage, CORS, security headers, OpenAPI generation, retention purge.
- Sign-in: sessions refused with no token, an expired token, a revoked token, a revoked key and a deactivated user; sign-out revokes on the server; only the token's keyed hash is stored; failed sign-ins are rate-limited and audited.
- Input size: a 20,000-character message is scanned in under 2 s on every text endpoint, including 20,000 Kazakh letters sent as `\uXXXX` escapes; oversized fields and bodies over 128 KiB are refused in under 2 s. Measured against the running API: 0.25 to 0.6 s for 20,000 characters.

## Frontend

```bash
cd frontend && npx vitest run
```

Unit tests cover the colour contrast of every token pair (the table in [DESIGN.md](DESIGN.md) comes from the same check), evidence highlighting by code point, the same-origin check, client-address handling, preference cookies, and the page role gate, including a member refused where analyst roles are required.

## End-to-end

Build and start the app, then run Playwright. `PW_CHROMIUM_PATH` points it at a Chromium you already have; leave it unset to use the one `npx playwright install` downloads:

```bash
cd frontend && npm run build && npm start
```

```bash
cd frontend && PW_CHROMIUM_PATH=/opt/pw-browsers/chromium npx playwright test --trace off
```

Variables:

- `QS_WEB_URL`: the web server to test (default `http://localhost:3000`).
- `QS_E2E_ANALYST_KEY`, `QS_E2E_MEMBER_KEY`: keys from `qazaqshield create-user`. Without them the signed-in tests are skipped.
- `QS_WEB_URL_API_DOWN`: a second web server whose `QS_API_URL` points nowhere. Without it the API-down tests are skipped.

What the specs cover:

- Every public page, plus the account page when signed in, in kk, ru and en, light and dark, at 1280 and 390 px, signed in and out: axe-core scans (WCAG 2.0, 2.1 and 2.2 A and AA rules; serious and critical issues fail the run), no console errors, no requests to outside hosts, no horizontal overflow.
- Sign-in: the cookie is HttpOnly, Secure and SameSite=Strict; no cookie sends you to sign-in; a sign-in posted from another site is refused; a wrong key and an unknown token are refused; sign-out revokes the token on the server; a sign-in target outside the site is ignored; a member can open the account page.
- The checker: a scam message, a legitimate OTP notice, a Cyrillic homograph URL that is never opened, arrow-key tab switching, history that keeps summaries only, one-time feedback, the root redirect to Kazakh and then to the last language used.
- States: loading, empty, 429, 500 and 502 errors, the network down between browser and server, failed feedback, and the API down for the checker, sign-in, Model and Method pages.
- Phones: every nav item on screen and the report reachable without horizontal scroll.

The run above used the Compose stack, keys made with `docker compose exec -T api qazaqshield create-user`, and an API-down server started with `docker run -p 127.0.0.1:3001:3000 -e QS_API_URL=http://127.0.0.1:9 qazaqshield-web:local`. CI does the same.

## Not yet covered

Load tests (only timing checks on long and pathological input exist), screen-reader testing with real assistive technology, cross-browser runs (Chromium only), and a run on Windows Docker Desktop.
