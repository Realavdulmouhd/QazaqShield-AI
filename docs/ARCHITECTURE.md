# Architecture

## Shape

One API service and one web client. The detection engine is a library inside the API process, not a separate service: it has no state, runs in milliseconds, and splitting it would add a network hop and a failure mode without a scaling benefit at this size. The one boundary that would justify a separate service is fetching untrusted URLs, which this release does not do (see "Egress policy for opening links").

```mermaid
flowchart LR
  B[Browser] -->|HTTPS, same origin| W[Next.js web<br/>CSP nonce, BFF routes]
  W -->|internal network, sign-in token| A[FastAPI API]
  A --> E[Engine library]
  A --> P[(PostgreSQL)]
  A --> R[(Redis<br/>rate limits)]
  O[Operator CLI] -->|import feeds, issue keys| P
  subgraph no internet egress
    A
    P
    R
  end
```

The browser talks only to the web server. The web server's route handlers forward scan, feedback, sign-in and sign-out requests to the API, so the API address never reaches the browser and the CSP can say `connect-src 'self'`.

## Web areas and sign-in

The web app has three areas with separate root layouts: public pages (checker, report, Learn, Method, Model, Privacy), the account area (sign-in and account pages) and the analyst workspace under `/{locale}/workspace` for analysts and administrators. The account area and the workspace share a theme cookie, dark by default; the public pages keep their own, light by default.

Workspace pages are server components that read the API with the user's token on every request. The only calls the browser itself makes go through `/api/ws/`, a route that forwards nine method and path pairs (open, change and annotate cases, read a kept message, download STIX and the Navigator layer, manage one's own keys, change a user's role) and refuses everything else with 404 before it reaches the API.

Sign-in exchanges an API key for an eight-hour sign-in token:

```mermaid
sequenceDiagram
  participant B as Browser
  participant W as Web server
  participant A as API
  B->>W: POST /api/auth/signin (form: api_key)
  W->>W: same-origin check
  W->>A: POST /v1/auth/sessions {api_key}
  A->>A: rate limit, find key, store HMAC(token), audit
  A-->>W: 201 {token, expires_at, user}
  W-->>B: 303, Set-Cookie qs_login (HttpOnly, Secure, SameSite=Strict, path /)
  B->>W: GET /kk/account (cookie)
  W->>A: GET /v1/auth/me (Authorization: Bearer token)
  A-->>W: user and role, or 401
  W-->>B: page, or redirect to sign-in
```

The key is used once and never stored by the web server or the browser. The API stores only the token's HMAC. Every signed-in page asks the API who the token belongs to on each request, so a revoked token, a revoked key, a deactivated user or a changed role takes effect on the next page load. Sign-out deletes the cookie and revokes the token on the API. The web server holds no key of its own: a request reaches the API with the user's token or with nothing.

## Engine pipeline

```mermaid
flowchart TD
  T[raw text] --> RF[refang hxxp / dot tricks]
  RF --> N[normalize: strip zero-width + bidi, NFKC<br/>record obfuscation signals]
  N --> L[language ID: per-word evidence]
  N --> RU[tactic rules kk/ru/en]
  N --> X[URL extraction]
  X --> U[static URL analysis + local threat intel]
  T --> M[classifier: char + word TF-IDF + rule features,<br/>sigmoid-calibrated LR]
  RU --> F[score fusion]
  U --> F
  M --> F
  N --> F
  F --> O[assessment: level, pattern, evidence spans,<br/>actions, limitations]
```

Code map:

| Concern | Module |
| --- | --- |
| Normalization, obfuscation signals | `backend/src/qazaqshield/engine/normalize.py` |
| Language identification | `engine/langid.py` |
| Tactic rules | `engine/rules.py` |
| Fusion, explanations | `engine/pipeline.py`, `engine/i18n.py` |
| URL extraction, analysis | `urlintel/extract.py`, `urlintel/analyzer.py` |
| SSRF / egress policy | `urlintel/netpolicy.py` |
| Training, features, model loading | `ml/train.py`, `ml/features.py`, `ml/registry.py` |
| Use cases (scan, history, feedback, stats, purge) | `services/scans.py` |
| Workspace queries (overview, scans, indicators, STIX, campaigns, Navigator layer, search) | `services/workspace.py` |
| Cases, kept text, admin pages, demo rows | `services/cases.py`, `services/content.py`, `services/admin.py`, `services/demo.py` |
| ATT&CK mapping | `engine/attack.py`; see [ATTACK](ATTACK.md) |
| Sign-in tokens | `services/auth.py`, `api/auth.py` |
| HTTP layer | `api/routes.py`, `api/workspace.py`, `api/deps.py`, `api/middleware.py` |
| Web pages, BFF routes, sign-in | `frontend/app/[locale]/(public)`, `frontend/app/[locale]/(account)`, `frontend/app/[locale]/(workspace)`, `frontend/app/api`, `frontend/lib/auth.ts` |

Route handlers call `services/*`; they never touch the model or build SQL.

## Score fusion

```
tactic = 1 - prod(1 - w_i)        rule weights; protective hits excluded
p_mal  = 1 - P(benign)            calibrated classifier
text   = a * p_mal + (1 - a) * tactic   (tactic alone if no model is loaded)
url    = max URL score            URL score = 1 - prod(1 - finding weight)
obf    = max of 0.4 bidi; 0.3 zero-width, mixed-script words or spaced letters; 0.2 full-width (3 or more)
risk   = 1 - (1 - text)(1 - url)(1 - obf);  at least 0.95 on a threat-intel match
level  = low < medium < high < critical, split at three thresholds
```

Protective rules (code notices, a friend paying the reader back) carry no weight. They cancel named tactic rules, and only for a match wholly inside their span: a repayment sentence that asks for nothing beyond a card number cancels `ASK_CARD_DETAILS`, and a code notice in Kazakh, Russian or English ("Растау кодыңыз: 5512. Оны ешкімге айтпаңыз.") cancels `SECRECY_REQUEST`; two Russian notices that say even bank staff will never ask also cancel `AUTHORITY_IMPERSONATION`. Bank warnings cancel nothing, so a warning that names a tactic has it counted. Five security reviews broke every design that let warning wording cancel a tactic, because a scammer can put the request after the warning or restate it with a pronoun where no word list looks.

Noisy-OR keeps independent signals additive while one strong signal is enough. `fuse()` in `engine/pipeline.py` is the only place the score is computed, and training evaluates that same function.

The weight `a` and the three thresholds come from the model manifest. Training chooses them on inner folds of the training data: the medium threshold is the lowest score at which at most 10% of harmless training messages would be flagged, high and critical allow 3% and 1%, and `a` is the value that then catches the most scams. The current model uses a = 0.4 and thresholds 0.3447, 0.4328 and 0.5055. Without a model the hand-set defaults apply: a = 0.6 and thresholds 0.25, 0.5 and 0.8. Link-only scans also use these defaults. Each response carries the thresholds and the weight it used, and the report draws its scale and formula from them.

`risk_score` ranks risk. It is **not** a probability of fraud, and the API and UI say so. `model_confidence` is the calibrated probability of the model's top class on data like its training data; it is also not a probability that an attack is real.

## Language identification

General-purpose detectors label whole documents and confuse short Cyrillic Kazakh with Russian. The module scores words instead:

1. Kazakh-only Cyrillic letters (ә ғ қ ң ө ұ ү һ і): strong Kazakh evidence.
2. Closed-class word lists for kk / ru / en.
3. Inflectional endings typical of each language.
4. Letters of the 2021 Kazakh Latin alphabet.

A message is "mixed" when the minority language has at least two clearly marked words and at least 20% of them. Counting marked words, not summed weights, matters: Kazakh letters are much stronger evidence than Russian endings, so weights alone hid real code-switching (found and fixed in testing).

The main open problem matches recent work on Kazakh-Russian code-switching: the hard part is telling an integrated Russian loanword from a real switch, not the choice of classifier. See Savelyev, "Loanword or Switch? The Annotation Boundary, Not the Model, Drives Kazakh-Russian Code-Switching Identification" ([arXiv 2608.00581](https://arxiv.org/abs/2608.00581)).

## Egress policy for opening links

The service never opens a link. Following redirects or reading TLS certificates would mean connecting to attacker-controlled hosts, so that work belongs in a separate worker with its own egress firewall, never in the API process and never from a developer machine. `urlintel/netpolicy.py` already holds the in-process half of the control: resolve once, reject the host if *any* address is non-public, allow ports 80 and 443 only, then connect to the checked address so DNS rebinding cannot swap it. For IPv4 it requires a global address and also blocks cloud metadata, CGNAT, 192.88.99.0/24 and 168.63.129.16. IPv6 is allow-listed: only global unicast (2000::/3) passes, minus NAT64, 6to4, Teredo and the AWS metadata address, so mapped, compatible, site-local and unique-local forms are all refused. Nothing calls the module yet. The worker must also bound DNS resolution time itself; the module does not.

## Data model

```mermaid
erDiagram
  users ||--o{ api_keys : has
  api_keys ||--o{ web_logins : "signs in with"
  users ||--o{ scans : owns
  scans ||--o{ scan_indicators : has
  scans ||--o| feedback : receives
  model_versions ||--o{ scans : produced
  users ||--o{ audit_events : acted
  scans ||--o| stored_messages : "kept with consent"
  cases ||--o{ case_scans : groups
  scans ||--o{ case_scans : "linked to"
  cases ||--o{ case_events : timeline
  users ||--o{ cases : "assigned to"
  threat_indicators
  datasets
```

`scans` hold a keyed fingerprint, never content; `is_demo` marks rows from `make demo-data`. `stored_messages` hold AES-256-GCM ciphertext only, for scans whose sender ticked the keep box. `case_events` record every change to a case with its actor. `web_logins` hold the HMAC of each sign-in token, its expiry and its revocation time. See [DATA_GOVERNANCE](DATA_GOVERNANCE.md).

## Decisions

Recorded as ADRs in [docs/adr](adr/). Versions were checked against PyPI and npm on 2026-12-17 (`echarts` and `lucide-react` again on 2026-12-19) and are pinned in `pyproject.toml`, `uv.lock` and `package-lock.json`.
