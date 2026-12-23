# 7. Threat-intel lookups against a local table only

Date: 2026-12-17. Status: accepted.

## Context

Calling third-party reputation APIs per scan would send users' URLs to others, add latency and fail when they fail.

## Decision

Feeds are imported into `threat_indicators` by an operator (`qazaqshield import-indicators` or the admin endpoint); scans query only that table. A hit raises risk to at least 0.95. A miss never lowers risk, and the response says that absence from feeds does not mean safe.

## Consequences

Freshness depends on import frequency. No user URL leaves the system.
