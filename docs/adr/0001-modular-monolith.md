# 1. One backend service, split by module

Date: 2026-12-17. Status: accepted.

## Context

One author, one product, latency-sensitive scans, no independent scaling needs yet.

## Decision

A single FastAPI process with modules `engine`, `urlintel`, `ml`, `services`, `api`, `db`. Detection modules do no I/O and do not import from `api` or `db`. The web app is a separate Next.js server because it has a different runtime, not to split the domain.

## Consequences

One deploy, one set of logs, plain function calls. The future URL fetcher is the one exception and will be its own service, because it must run in a different network zone.
