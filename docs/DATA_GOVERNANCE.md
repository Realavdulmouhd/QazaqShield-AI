# Data governance

## What the service receives and what it keeps

| Data | Received | Stored | Retention |
| --- | --- | --- | --- |
| Message text | Yes, in the request body | **No**, unless the sender ticks "Keep this message for review". Otherwise processed in memory, returned to the caller as `analysed_text`, then discarded | n/a |
| Message text kept for review | Only with the box ticked, which is off on every page load | AES-256-GCM ciphertext in `stored_messages`; the key (`QS_CONTENT_KEY`) is never in the database | `QS_CONTENT_RETENTION_DAYS`, default 30, and never longer than the scan |
| Full URL | Yes | **No.** Only the registrable domain (e.g. `example.kz`) | With the scan |
| Content fingerprint | Derived | HMAC-SHA256 of the normalized text under a server key | With the scan |
| Assessment (category, risk, indicator codes, weights) | Derived | Yes | `QS_SCAN_RETENTION_DAYS`, default 30 |
| Evidence excerpts | Derived | **No** (they are fragments of the message) | n/a |
| Feedback verdict and optional note | Yes | Yes; the note is capped at 500 characters and users are told not to put personal data in it | Deleted with the scan |
| Client IP | Yes | Only as an HMAC pseudonym in audit events, and as a rate-limit key in Redis for 65 s | Audit: `QS_AUDIT_RETENTION_DAYS`, default 365 |
| API key | Issued once | HMAC only | Until revoked |
| Sign-in token | Issued once at sign-in, then sent by the web server on each request | HMAC only, with the user, the key it came from, expiry, last use and revocation time | Eight hours; the row is deleted by `purge-expired` once expired |
| Cases | Created by an analyst | Title, status, severity, assignee, linked scans and a timeline of changes | No retention job yet: a case stays until an operator deletes it in the database. When a scan expires it drops out of its cases |
| Case notes | Typed by an analyst | Yes, as plain text. The form tells analysts not to paste message text or personal data | With the case |
| Preferences | Set by the browser | Cookies `qs_locale`, `qs_theme`, `qs_theme_account`, `qs_ws_side` in the browser only | One year |

Why a keyed hash and not plain SHA-256: short messages ("Ваш код 4821") can be recovered from an unkeyed hash by guessing. With a secret key, a leaked table alone does not allow that.

## Messages kept for review

Storage is off unless the operator sets `QS_CONTENT_KEY` (32 random bytes, base64). With no key, a request to keep a message is refused with 503 before anything is analysed, and nothing is written.

With a key:

- The sender decides, per message, with an unticked checkbox under the text box. The box resets after every check and on every page load. URL checks never store anything.
- Each message is sealed with AES-256-GCM under a fresh 96-bit random nonce, with the scan id as associated data, so a ciphertext copied onto another scan's row does not open. The table holds the ciphertext, the nonce, a 16-character keyed digest that identifies the key without revealing it, and the deletion date.
- Only an analyst or administrator can open the text, and only through a case the scan is linked to. Any analyst can open a case and link a scan to it, so this is an audit control, not a barrier between analysts. Opening it writes a `stored_message.view` audit event with the case id and adds a line to the case timeline. There is no bulk export of kept text.
- `purge-expired` deletes kept text past its date, and the read path refuses it even if the job has not run yet. Deleting a scan deletes its kept text.
- Losing the key makes every kept message unreadable. Rotating it is the same as deleting them, unless the old key is kept until they expire.

Tests read every column of every table after a scan without consent and find no trace of the text, check that the stored bytes are not the text and do not open without the key, and run the purge job.

Demo data from `make demo-data` keeps every twentieth scan above Low when a key is set, so the workspace can show the feature. Those texts are synthetic templates.

Browser history lives in the user's `localStorage` and holds result summaries only (tested: message text never reaches it).

## Deletion

`qazaqshield purge-expired` deletes scans past `expires_at` (cascading to indicators, feedback and kept text), kept text past its own date, expired sign-in tokens, and audit events past their retention. Run it daily (cron or a Kubernetes CronJob). Database backups must follow the same retention; see DEPLOYMENT.

## Training data

The current model uses only synthetic data written by the project (see [DATASET_CARD](DATASET_CARD.md)). User submissions are **never** used for training. Kept messages exist for an analyst to review a case; no code reads them for training, and they are deleted on schedule. Any future real dataset needs a documented source, licence, consent basis and de-identification step before it enters `data/`, and a `datasets` table record with its hash.

## Legal note

Kazakhstan's Law No. 94-V "On Personal Data and Their Protection" applies to an operator serving users in Kazakhstan, including rules on storing personal data in the country. The law was amended in 2026, so read the current consolidated text. This document describes engineering controls; it is not legal advice. A deploying organisation must confirm its own obligations.
