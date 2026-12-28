# 2. Do not store message text

Date: 2026-12-17. Status: accepted.

## Context

Pasted messages contain codes, card numbers and names. Storing them creates the most damaging breach this product could have.

## Decision

Store only derived results, the registrable domain of URLs, and an HMAC-SHA256 fingerprint of the normalized text under a server key. Return `analysed_text` and evidence to the caller, never persist them. A test asserts the text appears in no table after a scan.

## Consequences

No way to retrain on user traffic or re-score history with a new model; feedback cannot be checked against the original text. Both costs are accepted.
