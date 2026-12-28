# Security

## Reporting a vulnerability

Report privately through GitHub security advisories on this repository. Do not open a public issue. Include steps to reproduce and the affected version or commit. Test only against your own deployment; do not test against anyone else's.

## Baseline

| Standard | Use here |
| --- | --- |
| OWASP ASVS 5.0.0 (May 2025, still the latest stable release as of 2026-12-19) | Verification baseline. Target level: L2 for the API. |
| NIST SP 800-218 SSDF 1.1 | Development practices. SP 800-218 Rev. 1 (SSDF 1.2) is still an initial public draft (Dec 2025); it is tracked here, with no claim of conformance. |
| MITRE ATT&CK | Vocabulary for the tactics the detector reports (T1566, T1566.001, T1566.002, T1598, T1204.002, T1219, T1656). |

This project does not claim the system is secure in any absolute sense. Known residual risks are listed in [THREAT_MODEL](docs/THREAT_MODEL.md).

## Controls in place

| Area | Control | Where |
| --- | --- | --- |
| Authentication | 256-bit API keys; only HMAC-SHA256(key) stored; revocation; constant-format parsing. Browser sign-in exchanges a key for a 256-bit token that lasts eight hours; only its HMAC is stored; sign-out revokes it; revoking the key or deactivating the user ends it; sign-in is rate-limited and audited | `services/crypto.py`, `services/auth.py`, `api/auth.py`, `api/deps.py` |
| Authorization | Deny by default; roles `member`, `analyst`, `admin`; owner check on every scan read (admins can read any scan); 404 for both "missing" and "not yours". Signed-in pages are checked on the server on every request, and the role is read from the API each time | `api/deps.py`, `services/scans.py`, `frontend/lib/auth.ts`, `frontend/lib/access.ts` |
| Input validation | Pydantic strict models, `extra="forbid"`, length caps, NUL rejection; raw body cap enforced before parsing (128 KiB) | `api/schemas.py`, `api/middleware.py` |
| Error handling | RFC 9457 problem details; validation errors drop the rejected input; no stack traces | `api/app.py` |
| Rate limiting | Per user and per pseudonymous IP; Redis-backed across workers; degrades to per-process if Redis fails, with a capped table that prunes once per window; client IP taken from the last trusted `X-Forwarded-For` entry only | `services/ratelimit.py`, `api/deps.py`, `frontend/lib/client-ip.ts` |
| Injection | SQLAlchemy Core/ORM with bound parameters only; no string-built SQL | all |
| XSS | React escaping; no `dangerouslySetInnerHTML`; nonce-based CSP with `strict-dynamic`; `object-src 'none'` | `frontend/proxy.ts` |
| CSRF | The only credential cookie is `SameSite=Strict`; scan and feedback routes take JSON only; every BFF route checks Origin against Host, with a Sec-Fetch-Site fallback for `Origin: null`; sign-in redirects only to paths inside the site | `frontend/lib/origin.ts`, `frontend/lib/proxy-utils.ts`, `frontend/lib/access.ts` |
| SSRF | No outbound requests at request time; egress policy module for the future fetcher (public IPv4 and global-unicast IPv6 only, metadata and relay addresses blocked); API network has no internet route | `urlintel/netpolicy.py`, `compose.yaml` |
| CORS | Explicit origin allowlist, no credentials | `api/app.py` |
| Headers | HSTS, nosniff, `Referrer-Policy: no-referrer`, COOP, CORP, `frame-ancestors 'none'`, Permissions-Policy | both apps |
| Model integrity | joblib artifacts loaded only if SHA-256 matches the manifest and the optional pinned hash | `ml/registry.py` |
| Secrets | From environment only; `.env` git-ignored; production refuses the dev hash key | `config.py` |
| Logging | Structured JSON; metadata only (route, status, latency, request id); never bodies, query strings or keys | `api/middleware.py` |
| Audit | Key issuance, sign-in, failed sign-in, sign-out, feedback, threat-indicator changes recorded with actor and IP pseudonym; never the key or token | `audit_events` |
| Containers | Every container runs as a non-root user (app images uid 10001, Postgres uid 70, Redis uid 999). App and Redis containers have a read-only root FS and `cap_drop: ALL`; all have `no-new-privileges`, internal networks and health checks | Dockerfiles, `compose.yaml` |
| Supply chain | Lockfiles; CI actions pinned by commit SHA; pip-audit, npm audit, Trivy (fs, image, IaC), gitleaks, CodeQL, Bandit | `.github/` |

## Verified in tests

Message text and feedback receipts absent from every database table after a scan and feedback; signed-in pages refused with no cookie, an expired token, a revoked token, a revoked key or a deactivated user; the page role gate refusing a member where analyst roles are required (unit test); API routes refusing the wrong role; sign-in tokens stored only as digests; a failed commit returning 500, parallel first scans and duplicate feedback, unauthorized access, invalid tokens, cross-user isolation, role enforcement, body-size and text-length limits, NUL bytes, rate-limit behaviour, Redis outage, database outage (generic 500 without detail), CORS rejection, security headers, CSP nonce, cross-origin POST rejection, tampered model artifacts, path escape in the model manifest, and SSRF address classes. See [TESTING](docs/TESTING.md).
