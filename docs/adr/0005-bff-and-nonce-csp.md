# 5. Same-origin web server in front of the API, with a nonce CSP

Date: 2026-12-17. Status: accepted.

## Context

Browsers should not hold API keys, and the API should not be on the public internet.

## Decision

Next.js route handlers act as a backend-for-frontend: they check Origin, cap body size and forward to the internal API. Scan and feedback routes accept JSON only; the sign-in route accepts a form post (see [ADR 8](0008-browser-sign-in-with-short-tokens.md)). Every page gets a fresh nonce; CSP uses `strict-dynamic`. React's inline `style` attributes need `style-src-attr 'unsafe-inline'`, an accepted cost: it permits inline styles on elements, not inline scripts.

## Consequences

Pages render per request (no static caching). The CSP blocks injected scripts even if an escaping bug slips through.
