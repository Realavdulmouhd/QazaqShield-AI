# 6. HMAC-SHA256 for API key storage, not a password hash

Date: 2026-12-17. Status: accepted.

## Context

The server draws each key as 256 random bits; people do not choose them.

## Decision

Store HMAC-SHA256(server key, API key) and find the key by an indexed lookup on that digest. Timing differences in the lookup reveal nothing an attacker can use, because they cannot choose digests without the server key. A slow hash (Argon2) only helps against guessing low-entropy secrets; it would add tens of milliseconds to every request for no gain here.

## Consequences

Leaking the database alone does not reveal keys. Leaking `QS_HASH_KEY` too still does not, because the keys cannot be brute-forced. Rotating the hash key revokes every key.
