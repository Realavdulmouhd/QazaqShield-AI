# Roadmap

Ordered by what most improves real-world usefulness. Nothing here is promised by a date.

## Next release

The signed-in workspace: cases that group related scans, message storage for users who consent to it, a threat-intelligence view, analyst pages behind the sign-in this release adds, and a technical report with a citation file. Each will ship with its own docs and tests.

## After that

1. Real, licensed data. Find or collect Kazakh and Russian scam messages with a clear licence and consent basis; record each in `datasets`. Re-evaluate, publish per-language numbers and refit the fusion weights and thresholds on that data.
2. Transformer baseline. Fine-tune a multilingual encoder (XLM-R or a Kazakh-aware model) and compare it against the hybrid on the same grouped splits. Ship it only if it wins on unseen campaigns and stays within a CPU latency budget.
3. Threat-feed ingestion. Scheduled import from URLhaus and similar feeds, with licence terms recorded per source and stale-entry expiry.
4. Isolated URL fetcher. A separate worker in its own network namespace that follows redirects, reads TLS and DNS facts and never runs page scripts. Uses `urlintel/netpolicy.py`; DNS rebinding blocked by connecting to the checked address.

## Later

- Kazakh in Latin script and transliterated Russian.
- Key management for members in the account page, instead of operator-issued keys.
- Admin review queue for feedback; feedback never trains a model without review.
- Load tests, cross-browser e2e, screen-reader testing.
- Browser extension and Telegram bot as thin clients of the same API.

## Not planned

Automatic blocking or takedown requests, sender attribution, storing message text.
