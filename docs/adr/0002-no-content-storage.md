# 2. Do not store message text without consent

Date: 2026-12-17, amended 2026-12-23. Status: accepted.

## Context

Pasted messages contain codes, card numbers and names. Storing them creates the most damaging breach this product could have.

The first release stored no text at all. Analysts working a case then had only rule codes and domains to go on, and could not read the message a sender wanted them to look at.

## Decision

By default, store only derived results, the registrable domain of URLs, and an HMAC-SHA256 fingerprint of the normalized text under a server key. Return `analysed_text` and evidence to the caller, never persist them. A test reads every table after a scan and asserts the text appears nowhere.

The amendment adds one exception. A sender may tick "Keep this message for review", off by default. The text is then stored as AES-256-GCM ciphertext under a key held outside the database (`QS_CONTENT_KEY`), with the scan id as associated data. It is deleted after `QS_CONTENT_RETENTION_DAYS` (30 by default) or with its scan, whichever comes first. Only analysts and administrators can read it, only through a case the scan is linked to, and every reading is audited. Any analyst can link a scan to a case, so the audit trail is the control. Without a key the box is refused and nothing is stored.

## Consequences

Without consent there is still no way to retrain on user traffic or re-score history with a new model, and feedback cannot be checked against the original text. Both costs are accepted.

With consent, a database dump alone does not reveal kept text, but someone holding both the dump and the key does. The key has to be guarded like the database password. An analyst account can read the kept text of any case it can open, so analyst access needs the same care. Kept text is not used for training.
