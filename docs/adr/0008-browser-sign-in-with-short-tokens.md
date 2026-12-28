# 8. Browser sign-in exchanges an API key for a short-lived token

Date: 2026-12-19. Status: accepted.

## Context

Signed-in pages need to know who the user is and what role they hold. Users already have an operator-issued API key. Keeping that key in the browser (in storage or a cookie) would expose a long-lived credential to every script bug and to anyone with the computer. The web server must also never act with authority of its own.

## Decision

`POST /v1/auth/sessions` takes the key once and returns a random 256-bit token that lasts eight hours. The API stores only HMAC(token), linked to the user and to the key it came from. The web server puts the token in a cookie marked HttpOnly, Secure, SameSite=Strict, path `/`, and sends it to the API as a bearer token. Every signed-in page asks the API for the account on each request and checks the role on the server. Sign-out revokes the token on the API and clears the cookie. Sign-in is a plain form post, so it works without JavaScript, and it is rate-limited and audited with the key prefix only. The web server holds no key of its own.

## Consequences

A stolen cookie is useful for at most eight hours and dies on sign-out or when the key is revoked. A role change applies on the next page load, at the cost of one API call per signed-in page. A sign-in that ends mid-task sends the user back to the sign-in page. There are no passwords or sign-up; keys still come from the operator.
