# Testing

Results from the run on 2026-12-24, on Linux with Python 3.13, Node 22, PostgreSQL 16 and Redis 7, after `make train`:

| Suite | Command | Result |
| --- | --- | --- |
| Backend unit, API, DB, ML, language, security | `cd backend && uv run pytest` | 924 passed, 1 skipped; 88% line coverage with `--cov=qazaqshield` |
| Same, with no trained model | the same, with `models/` absent | 833 passed, 92 skipped, 87% line coverage |
| Lint, format, types, static security | `make lint` | clean: ruff, ruff format, mypy strict on 45 files, bandit `-ll`, `tsc` |
| Dependency audit | `cd backend && uv run pip-audit --skip-editable`; `cd frontend && npm audit` | no known vulnerabilities |
| Migrations | `alembic upgrade head`, `check`, `downgrade base`, `upgrade head`, `check` on an empty database | each step succeeds; both checks report no new upgrade operations |
| Frontend unit | `cd frontend && npx vitest run` | 158 passed in 7 files |
| Production build | `cd frontend && npm run build` | succeeded |
| End-to-end and accessibility | see below | 82 passed, 5 of them against an API-down web server |
| Compose | `docker compose up -d --build --wait` on a fresh volume | images built in about 6 minutes, model training included; db, redis, api and web healthy 17 s after start; migrate exited 0. Behind a TLS-intercepting proxy the images were built with `docker build --secret id=extra_ca,...` first |

The one skip with a model is the check that only runs when no sealed set is live. The 92 skips without a model are the checks that need one: 48 pipeline checks, 40 ReDoS timings through the full pipeline and 3 ML artifact checks, each printing `no trained model; run make train`, plus that same sealed-set check.

Not run for this release: Trivy, gitleaks and CodeQL. They run in CI.

## Backend

Database tests need PostgreSQL. They use `QS_TEST_DATABASE_URL` (default `postgresql+psycopg://qazaqshield:devpass@localhost:5432/qazaqshield_test`), drop and recreate the schema with Alembic, and truncate between tests. Tests marked `db` are skipped with a clear reason if the database is down.

What the suites cover:

- Normalization and language: zero-width, bidi, full-width, mixed-script; kk/ru/en/mixed/unknown; Kazakh-specific letters; Russian loanwords inside Kazakh.
- Rules: each tactic in each language, plus negatives: negation ("никому не сообщайте код"), protective bank notices, a friend paying the reader back, words that merely contain a trigger stem, and wording close to a request that asks for nothing ("read the code of conduct"). The positives include the messages five security reviews used to hide requests behind warning wording, in all three languages: a pitch after "Мошенники пишут", exceptions ("помимо", "басқа", "apart from"), a request restated with a pronoun, requests in the infinitive, decoy warnings, and repayment sentences that also ask for a code, SMS digits, card details or the back of the card. Every tactic rule must cite an ATT&CK technique from a list checked against MITRE's ATT&CK v20.2 STIX data (see [ATTACK](ATTACK.md)).
- URL analysis: punycode and Cyrillic homographs of protected brands, typosquats, lure subdomains, shorteners, IP and obfuscated-IP hosts, userinfo tricks, executable downloads, official domains, defanged input.
- Egress policy: private, loopback, link-local, CGNAT, multicast, IPv4-mapped IPv6, metadata addresses.
- Pipeline: empty and huge input, emoji, code-point spans, no-model mode. The scam sentences from the task reach Medium or above; the grant notice and four ordinary messages stay below High.
- ML: artifact hash check, tampered artifact, manifest path escape, grouped CV leaves no campaign on both sides; the sealed set shares no template or message with training, covers every class in every language, and was written against the current rules (a hash of `rules.py` that ignores Windows line endings).
- Workspace API: with the keep box unticked, a scan of a message with a marker string leaves the marker in no column of any table; with it ticked, the stored bytes are not the text, do not open without the key or under another scan's id, and the retention job deletes them; keeping without a key is refused with nothing written; kept text opens only for an analyst on a linked case and each reading is audited; case lifecycle and timeline; scan filters and sorting; the fusion formula on scan detail matches the stored score; overview counts; indicator and search queries; the STIX bundle validates against the OASIS STIX 2.1 JSON schemas in `tests/stix21/`, and a broken one is rejected; campaign windows; the ATT&CK Navigator layer; admin pages refused to analysts; role changes; own API keys; demo rows marked and refused in production.
- ATT&CK: every technique id the rules and link findings use is in the list checked against ATT&CK v20.2, and none is revoked or deprecated.
- API: privacy (message text absent from every table after a scan and feedback), auth, roles, cross-user isolation, pagination, 413/415/422, rate limits, Redis outage, DB outage, CORS, security headers, OpenAPI generation, retention purge.
- Sign-in: sessions refused with no token, an expired token, a revoked token, a revoked key and a deactivated user; sign-out revokes on the server; only the token's keyed hash is stored; failed sign-ins are rate-limited and audited.
- Input size: a 20,000-character message is scanned in under 2 s on every text endpoint, including 20,000 Kazakh letters sent as `\uXXXX` escapes; oversized fields and bodies over 128 KiB are refused in under 2 s. The timing tests allow 2.0 s per input when `CI=true` and 6.0 s elsewhere, and check that doubling the length from 10,000 to 20,000 characters at most triples the time, so a quadratic pass fails on a fast machine too. Measured on the Compose stack, on four cores: 0.8 to 0.9 s for the slowest 20,000-character inputs in `tests/test_redos.py`, through the web server and straight to the API.

## Frontend

```bash
cd frontend && npx vitest run
```

Unit tests cover the colour contrast of every token pair (the table in [DESIGN.md](DESIGN.md) comes from the same check), evidence highlighting by code point, the same-origin check, client-address handling, preference cookies, the page role gate, including a member refused where analyst roles are required, the workspace proxy's list of allowed calls (and the near misses it refuses), and the workspace strings: every key and placeholder present in all three languages, with no curly quotes, long dashes or hidden characters.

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
- `QS_E2E_ADMIN_KEY`, `QS_E2E_ANALYST_KEY`, `QS_E2E_MEMBER_KEY`: keys from `qazaqshield create-user`. Without them the signed-in tests are skipped.

The workspace specs expect demo rows (`make demo-data`, which needs `QS_ENV` other than `production`) and a `QS_CONTENT_KEY`, so that cases and kept messages exist. They sign in many times, so raise `QS_RATE_LIMIT_SIGNIN_PER_MINUTE` for the run; CI sets 1000.
- `QS_WEB_URL_API_DOWN`: a second web server whose `QS_API_URL` points nowhere. Without it the API-down tests are skipped.

What the specs cover:

- Every public page, plus the account page when signed in, in kk, ru and en, light and dark, at 1280 and 390 px, signed in and out: axe-core scans (WCAG 2.0, 2.1 and 2.2 A and AA rules; serious and critical issues fail the run), no console errors, no requests to outside hosts, no horizontal overflow.
- Sign-in: the cookie is HttpOnly, Secure and SameSite=Strict; no cookie sends you to sign-in; a sign-in posted from another site is refused; a wrong key and an unknown token are refused; sign-out revokes the token on the server; a sign-in target outside the site is ignored; a member can open the account page.
- The checker: a scam message, a legitimate OTP notice, a Cyrillic homograph URL that is never opened, arrow-key tab switching, history that keeps summaries only, one-time feedback, the root redirect to Kazakh and then to the last language used.
- States: loading, empty, 429, 500 and 502 errors, the network down between browser and server, failed feedback, and the API down for the checker, sign-in, Model and Method pages.
- Phones: every nav item on screen and the report reachable without horizontal scroll.
- Workspace: every page, a scan and a case, in kk, ru and en, light and dark, at 1280 and 390 px, signed in as an administrator, with the same axe, console, outside-request and overflow checks, and the demo banner present. Signed out, as a member and as an analyst on admin pages, access is refused. Keyboard alone reaches the search box with a visible focus ring and opens a scan by id. The phone drawer closes on Escape and returns focus; the sidebar collapses and stays collapsed. A case is opened from a scan, triaged and noted; a kept message is read and the reading shows in the audit log; the STIX and Navigator downloads; an API key is shown once and revoked; empty and not-found states; the proxy refuses unlisted paths and other origins; with the API down the workspace says so.

The run above used the API started with `uvicorn` and the web app with `npm start`, keys made with `qazaqshield create-user`, and an API-down server started with `QS_API_URL=http://127.0.0.1:8999 npx next start -p 3001`. CI runs the same specs against the Compose stack.

## Not yet covered

The workspace loading state (written, but not reached by a test: the API answers too fast to see it), load tests (only timing checks on long and pathological input exist), screen-reader testing with real assistive technology, cross-browser runs (Chromium only), and a run on Windows Docker Desktop.
