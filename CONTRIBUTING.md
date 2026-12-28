# Contributing

## Ground rules

- Test only against systems you own or are authorized to test. Never point the scanner, tests or tooling at third-party sites.
- Do not add real people's messages, phone numbers or names to tests or data. Use invented values.
- Every new dataset needs a recorded source and licence (see [DATA_GOVERNANCE](docs/DATA_GOVERNANCE.md)).
- Report numbers you measured, with the command that produced them. No estimates in docs.
- Do not word anything to suggest government, bank or vendor endorsement.

## Workflow

1. Read [DEVELOPMENT](docs/DEVELOPMENT.md) and set up with `make setup`.
2. Branch from `main`. Keep changes small.
3. Add tests with the change: a detection rule needs positive and negative cases in all three languages.
4. Run `make lint` and `make test` (and `make e2e` for UI changes).
5. Update docs touched by the change, and `CHANGELOG.md`.
6. Open a pull request describing what changed and how you checked it.

Security issues go through private advisories, not pull requests; see [SECURITY](SECURITY.md).
