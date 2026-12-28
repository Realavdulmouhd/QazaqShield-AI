# API

Base path `/v1`. JSON in and out. The live OpenAPI document is served at `/openapi.json`, with Swagger UI at `/docs` when `QS_DOCS_ENABLED=true`; that document is generated from the code and wins over this page if they disagree.

## Authentication

Send `X-API-Key: qs_<8 hex>_<secret>`. An operator issues keys:

```bash
cd backend && uv run qazaqshield create-user --email analyst@example.test --role analyst
```

The key prints once. Only its HMAC is stored. Scan endpoints also accept anonymous calls (lower rate limit); history and feedback without a receipt need a key or a sign-in token.

A browser signs in by exchanging its key for a sign-in token (`POST /v1/auth/sessions`), which the web server keeps in an HttpOnly cookie and sends as `Authorization: Bearer <token>`. The token lasts eight hours and only its HMAC is stored. A request may carry a key or a token, not both (400). An unknown, expired or revoked token gets 401 with `WWW-Authenticate: Bearer`. Revoking the key or deactivating the user ends its tokens, and the role is read again on every request.

| Role | Can |
| --- | --- |
| anonymous | scan; send feedback with the receipt from that scan |
| member | the above, plus history and own scans |
| analyst | plus `GET /v1/admin/stats` |
| admin | plus threat-indicator management |

## Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/v1/scans/message` | `{"text": "...", "locale": "kk"\|"ru"\|"en"}`; text 1 to 20 000 characters. `locale` sets the explanation language only |
| POST | `/v1/scans/url` | `{"url": "...", "locale": ...}`; static analysis only, the URL is never fetched |
| GET | `/v1/scans` | `?limit=1..100&cursor=...&risk=high` |
| GET | `/v1/scans/{id}` | 404 if it is not yours (admins can read any scan) |
| POST | `/v1/scans/{id}/feedback` | `{"verdict": "correct"\|"false_positive"\|"false_negative"\|"wrong_category", "suggested_category"?, "note"? (≤500), "receipt"?}`; one per scan, 409 on repeat |
| POST | `/v1/auth/sessions` | `{"api_key": "qs_..."}` (at most 80 characters) gives 201 `{"token", "expires_at", "user": {"id", "email", "role"}}` with `Cache-Control: no-store`. 401 on a wrong key; 429 after 10 attempts a minute from one address. Successes and failures are audited with the key prefix only |
| DELETE | `/v1/auth/sessions/current` | 204; revokes the token the request was made with. 400 when the request used an API key |
| GET | `/v1/auth/me` | `{"user", "expires_at"}`; `expires_at` is null for an API key |
| GET | `/v1/model` | active model version, its evaluation and its `fusion` parameters (`model_weight`, `medium`, `high`, `critical`); 503 when no model is loaded |
| GET | `/v1/admin/stats` | `?days=1..365` (default 30); aggregate counts |
| POST | `/v1/admin/threat-indicators` | `{"kind": "domain"\|"url"\|"ip", "value", "source", "threat_type", "confidence"}` |
| DELETE | `/v1/admin/threat-indicators/{id}` | deactivates |
| GET | `/health/live`, `/health/ready` | ready checks the database |
| GET | `/metrics` | Prometheus; block it at the edge |

## Scan response (abridged)

```json
{
  "scan_id": "6f1c...", "receipt": "...", "kind": "message",
  "category": "credential_harvesting", "risk_level": "critical", "risk_score": 0.83,
  "model_confidence": 0.71,
  "category_scores": {"benign": 0.08, "credential_harvesting": 0.71, "...": 0.0},
  "components": {"text": 0.78, "tactic_rules": 0.9, "model_p_non_benign": 0.72,
                 "url": 0.7, "obfuscation": 0.0},
  "language": {"detected": "mixed", "distribution": {"kk": 0.55, "ru": 0.45},
               "evidence_share": 0.8, "is_mixed": true},
  "indicators": [{"code": "ASK_OTP_CODE", "source": "rule", "severity": "high", "weight": 0.8,
                  "title": "...", "evidence": "...", "span": [12, 34], "attack_techniques": ["T1598"]}],
  "urls": [{"input": "egov-kz.com", "host": "egov-kz.com", "registrable_domain": "egov-kz.com",
            "score": 0.7, "impersonated_brand": "eGov.kz",
            "findings": [{"code": "TYPOSQUAT_OF_BRAND", "severity": "high", "weight": 0.7, "...": "..."}],
            "threat_intel_matches": []}],
  "recommendations": [{"code": "...", "text": "..."}],
  "limitations": [{"code": "CONTEXT_UNKNOWN", "text": "..."}],
  "thresholds": {"medium": 0.4089, "high": 0.5162, "critical": 0.601}, "model_weight": 0.6,
  "model_version": "message-clf-20261223-8c277d6f",
  "analysed_text": "...",
  "created_at": "2026-12-17T10:00:00Z"
}
```

`span` is in Unicode code points of `analysed_text` (the normalized text), not of the input and not UTF-16. `model_p_non_benign` is -1 when no model is loaded. `model_confidence` is the model's certainty about its own label. It is not the probability that the message is an attack. `thresholds` are the score cut-offs for each risk level, from the active model or the defaults (0.25, 0.5, 0.8) when none is loaded; clients should draw risk scales from them. `model_weight` is the share of the text score taken from the model (null when no model ran). `receipt` appears once; keep it if you want to send feedback without a key.

## Errors

RFC 9457 `application/problem+json`:

```json
{"type": "about:blank", "title": "Unprocessable Content", "status": 422,
 "detail": "text: String should have at most 20000 characters", "request_id": "..."}
```

Validation errors never echo your input. Codes in use: 400, 401, 403, 404, 409, 413 (body over 128 KiB), 415, 422, 429 (with `Retry-After` and `RateLimit-*` headers), 500, 503.

## Pagination

Cursor-based. Pass `next_cursor` back as `cursor`; `null` means the end. Cursors are opaque.
