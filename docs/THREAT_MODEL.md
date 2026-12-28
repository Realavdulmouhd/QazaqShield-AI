# Threat model

Method: data-flow diagram, STRIDE per trust boundary, then residual risks. Reviewed 2026-12-19 against the code in this release.

## Assets

1. Text users paste: may contain personal data, account numbers, one-time codes.
2. API keys, sign-in tokens and the server hash key (`QS_HASH_KEY`).
3. Scan history (derived results), feedback, audit log.
4. Threat-intelligence records and their licence terms.
5. The model artifact and its integrity.
6. The service's credibility: a wrong "low risk" answer can cost a user money.

## Trust boundaries

```mermaid
flowchart LR
  U[User browser] -- TB1 internet --> W[Web server]
  W -- TB2 internal --> A[API]
  A -- TB3 --> D[(Postgres)]
  A -- TB3 --> R[(Redis)]
  Op[Operator] -- TB4 CLI --> D
  F[Future URL fetcher] -. TB5 untrusted internet .-> X[Suspicious hosts]
```

## STRIDE

| Boundary | Threat | Mitigation | Residual |
| --- | --- | --- | --- |
| TB1 | **S** Forged requests from other sites | Scan and feedback routes take JSON only. Every BFF route checks `Origin` against `Host`; a form post that arrives with `Origin: null` passes only when `Sec-Fetch-Site` says same-origin. The sign-in cookie is `SameSite=Strict` | Low |
| TB1 | **S** Stolen sign-in cookie | `HttpOnly`, `Secure`, `SameSite=Strict`, path `/`; eight-hour expiry; only its HMAC is stored; sign-out revokes it on the API; revoking the key ends every token made from it | Medium on a shared computer until sign-out or expiry |
| TB1 | **S** Guessing API keys on the sign-in form | 10 attempts a minute per address, failures audited with the key prefix only, keys carry 256 bits of secret | Low |
| TB1 | **D** Locking everyone out of sign-in | The limit is per address. With `QS_TRUST_FORWARDED_FOR=0` all browsers share the web server's address, so one visitor can use up the shared limit | Medium until the edge proxy forwards client addresses (see DEPLOYMENT) |
| TB1 | **T** Open redirect after sign-in | `next` must be a path inside the same language prefix; anything else falls back to the account page; tested | Low |
| TB1 | **T** XSS through echoed message text | React escaping, strict CSP with nonces; evidence rendered as text nodes | Low |
| TB1 | **D** Flooding scans | Per-IP and per-user limits, body cap, text cap, rule matching tested on pathological input | Medium: IP limits are weak against botnets; add a WAF or proof-of-work before public launch |
| TB1 | **I** Message text leaking through logs or caches | Logs hold metadata only; `Cache-Control: no-store` on API and BFF; text never persisted | Low |
| TB2 | **S** Spoofed client IP via `X-Forwarded-For` | API reads the entry `QS_TRUSTED_PROXY_HOPS` from the right. Web forwards only the last XFF entry, the one its own proxy appended, and only when `QS_TRUST_FORWARDED_FOR=1`; otherwise all anonymous callers share one limit | Medium if misconfigured; documented in DEPLOYMENT |
| TB2 | **E** Member reaching admin or analyst endpoints and pages | Role dependency on every admin route; signed-in pages read the role from the API on every request. No analyst page exists yet; the page role gate is unit-tested, and the API routes are tested for no credential, expired, revoked and wrong role | Low |
| TB2 | **E** Web server acting with its own authority | The web server holds no API key; it forwards only the user's own token | Low |
| TB2 | **I** Enumerating other users' scans | UUIDv4 ids, owner check, uniform 404 | Low |
| TB3 | **T** SQL injection | Bound parameters only | Low |
| TB3 | **I** Database dump | No content stored; fingerprints are keyed HMACs; API keys and sign-in tokens stored as HMACs | Medium: derived categories and domains remain; encrypt volumes at rest in production |
| TB4 | **T** Poisoned threat feed (attacker lists a competitor's domain) | Operator-only import; per-source records; deactivation endpoint; audit log | Medium: no automatic feed validation yet |
| TB4 | **T** Malicious model artifact (pickle) | Hash check against manifest and pinned config hash | Low if `QS_MODEL_SHA256` is pinned; medium otherwise |
| n/a | **Adversarial evasion** of detection | Normalization defeats zero-width, bidi, full-width and mixed-script tricks; char n-grams tolerate spelling noise | High: paraphrased or novel scams can score low. The UI says so on every result |
| n/a | **Feedback poisoning** | Feedback needs a key or a one-time receipt; one per scan; not used for automatic retraining | Low today; becomes high if feedback ever feeds training without review |
| TB5 | **SSRF / DNS rebinding** from a future fetcher | Separate service, egress firewall, `netpolicy` checks every resolved address (IPv4 public ranges minus metadata, CGNAT, 6to4 relay and Azure host addresses; IPv6 only inside 2000::/3 minus NAT64, 6to4, Teredo and the AWS metadata address), connect to the checked IP | Not yet exercised: the fetcher does not exist. DNS lookups have no timeout of their own; the fetcher must bound them |

## Abuse of the product itself

An attacker can use the scanner as an oracle, editing a scam until it scores "low". Rate limits slow this down but do not stop it. This risk is accepted: the same holds for every public filter, and the defensive value to users outweighs it. The API does not return raw model weights or per-feature contributions.

## Out of scope for this slice

Account sign-up and passwords (keys are issued by an operator and exchanged for a sign-in token), file uploads (none accepted), multi-tenant organisations.
