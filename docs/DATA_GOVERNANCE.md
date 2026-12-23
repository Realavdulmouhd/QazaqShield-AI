# Data governance

## What the service receives and what it keeps

| Data | Received | Stored | Retention |
| --- | --- | --- | --- |
| Message text | Yes, in the request body | **No.** Processed in memory, returned to the caller as `analysed_text`, then discarded | n/a |
| Full URL | Yes | **No.** Only the registrable domain (e.g. `example.kz`) | With the scan |
| Content fingerprint | Derived | HMAC-SHA256 of the normalized text under a server key | With the scan |
| Assessment (category, risk, indicator codes, weights) | Derived | Yes | `QS_SCAN_RETENTION_DAYS`, default 30 |
| Evidence excerpts | Derived | **No** (they are fragments of the message) | n/a |
| Feedback verdict and optional note | Yes | Yes; the note is capped at 500 characters and users are told not to put personal data in it | Deleted with the scan |
| Client IP | Yes | Only as an HMAC pseudonym in audit events, and as a rate-limit key in Redis for 65 s | Audit: `QS_AUDIT_RETENTION_DAYS`, default 365 |
| API key | Issued once | HMAC only | Until revoked |
| Sign-in token | Issued once at sign-in, then sent by the web server on each request | HMAC only, with the user, the key it came from, expiry, last use and revocation time | Eight hours; the row is deleted by `purge-expired` once expired |
| Preferences | Set by the browser | Cookies `qs_locale`, `qs_theme`, `qs_theme_account` in the browser only | One year |

Why a keyed hash and not plain SHA-256: short messages ("Ваш код 4821") can be recovered from an unkeyed hash by guessing. With a secret key, a leaked table alone does not allow that.

Browser history lives in the user's `localStorage` and holds result summaries only (tested: message text never reaches it).

## Deletion

`qazaqshield purge-expired` deletes scans past `expires_at` (cascading to indicators and feedback), expired sign-in tokens, and audit events past their retention. Run it daily (cron or a Kubernetes CronJob). Database backups must follow the same retention; see DEPLOYMENT.

## Training data

The current model uses only synthetic data written by the project (see [DATASET_CARD](DATASET_CARD.md)). User submissions are **never** used for training: the service does not store them. Any future real dataset needs a documented source, licence, consent basis and de-identification step before it enters `data/`, and a `datasets` table record with its hash.

## Legal note

Kazakhstan's Law No. 94-V "On Personal Data and Their Protection" applies to an operator serving users in Kazakhstan, including rules on storing personal data in the country. The law was amended in 2026, so read the current consolidated text. This document describes engineering controls; it is not legal advice. A deploying organisation must confirm its own obligations.
