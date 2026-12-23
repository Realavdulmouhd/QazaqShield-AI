# Deployment

This repository has not been deployed publicly. The steps below describe a single-host deployment with Docker Compose; adapt them for your platform.

## Build

```bash
docker compose build
```

Behind a TLS-intercepting proxy, pass its CA as a BuildKit secret (it is mounted only for the download steps and never lands in a layer):

```bash
docker build --secret id=extra_ca,src=/path/to/ca.crt -t qazaqshield-api:local backend
```

The API image trains the model during the build, so the artifact hash is fixed per image. Read it from `GET /v1/model` (`sha256`) and set `QS_MODEL_SHA256` to pin it.

Both images run as an unprivileged user (uid 10001). Compose runs Postgres as its image's `postgres` user (uid 70) and Redis as uid 999, drops every Linux capability from the app containers, mounts their file systems read-only, and gives each service a health check.

## Configure

```bash
cp .env.example .env
```

Set `QS_DB_PASSWORD` and `QS_HASH_KEY` to long random values (`python -c "import secrets; print(secrets.token_hex(32))"`; hex, because the password goes into a URL). Keep `.env` out of git; in production use your platform's secret store. **Rotating `QS_HASH_KEY` invalidates every API key, sign-in and receipt**; plan a re-issue.

## Run

```bash
docker compose up -d --wait
```

Compose runs migrations in a one-shot `migrate` service, then the API and web. `--wait` returns once `db`, `redis`, `api` and `web` report healthy; `docker compose ps` should list all four as `healthy` and `migrate` as exited with code 0. Only the web port is published, and only on 127.0.0.1. Put a TLS-terminating reverse proxy (Caddy, nginx, a cloud load balancer) in front and set:

- `QS_TRUST_FORWARDED_FOR=1` on web, only when that proxy appends the client address to `X-Forwarded-For`. Web then forwards the last entry and ignores the rest, which a client can forge. The API already trusts one hop (the web container).
- With `QS_TRUST_FORWARDED_FOR=0` (the default) web sends no client address, so every anonymous caller shares one rate limit, and so does every sign-in attempt: one visitor sending 10 wrong keys a minute blocks sign-in for everyone. Fix this before opening sign-in to the public. Callers with API keys keep their own limits.
- The API reads `X-Forwarded-For` itself, counting `QS_TRUSTED_PROXY_HOPS` entries from the right. Never publish the API port: a caller that reaches it directly can write that header and pick its own address.
- `QS_DOCS_ENABLED=false` on the API.
- HSTS is already sent; preload only once you are sure.
- `/metrics` stays on the internal network.

## Windows with Docker Desktop

For Windows 10 or 11 with Docker Desktop on the WSL 2 back end, in Windows PowerShell 5.1. Run each line on its own. These steps were checked with the same images and Compose file on Linux, not on a Windows machine.

1. Install Docker Desktop, start it, and wait until it says the engine is running.
2. Open PowerShell in the repository folder:

```powershell
Set-Location C:\QazaqShield-AI
```

3. Create `.env` from the example:

```powershell
Copy-Item .env.example .env
```

4. Make two random values and paste them into `.env` as `QS_DB_PASSWORD` and `QS_HASH_KEY` (run the line twice). Hex keeps the password safe inside the database URL:

```powershell
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); -join ($b | ForEach-Object { $_.ToString("x2") })
```

```powershell
notepad .env
```

5. Build and start:

```powershell
docker compose up -d --build --wait
```

6. Check that every service is healthy:

```powershell
docker compose ps
```

7. Open http://localhost:3000.
8. Issue a key to sign in with:

```powershell
docker compose exec api qazaqshield create-user --email analyst@qazaqshield.test --role analyst
```

9. Stop the stack (the database volume stays):

```powershell
docker compose down
```

The repository's `.gitattributes` forces LF line endings, so files checked out on Windows still work inside the Linux containers. The first build trains the model inside the API image and takes a few minutes. If port 3000 is taken, stop whatever holds it or change the published port in `compose.yaml`. The sign-in cookie is `Secure`. Chrome, Edge and Firefox accept it on `http://localhost`; Safari does not, and no browser accepts it on a LAN address over plain HTTP. Use Chrome, Edge or Firefox on localhost, or put TLS in front.

## Before going public

- [ ] Pin images by digest, not tag.
- [ ] Pin `QS_MODEL_SHA256`.
- [ ] Encrypt the Postgres volume and backups at rest.
- [ ] Add edge rate limiting or bot protection; per-IP limits alone are weak.
- [ ] Run `qazaqshield purge-expired` daily (`docker compose exec api qazaqshield purge-expired`). It deletes expired scans, expired sign-in tokens and old audit events.
- [ ] Ship logs to a store with access control; they hold IP pseudonyms, not IPs.
- [ ] Confirm personal-data obligations for your jurisdiction (see DATA_GOVERNANCE).
- [ ] Make sure nothing in the UI or domain suggests government or bank affiliation.

## Backups

`pg_dump` nightly, encrypted, kept no longer than the scan retention (30 days by default), so deleted scans do not live on in backups. Test a restore at least once a quarter. Redis holds only rate-limit counters and needs no backup.

## Incident response

1. Contain. Revoke affected API keys (`UPDATE api_keys SET revoked_at = now() WHERE prefix = '...'`); that also ends every sign-in made with them. To sign everyone out, `UPDATE web_logins SET revoked_at = now() WHERE revoked_at IS NULL`. Rotate `QS_HASH_KEY` if it may have leaked, and take the web container off the edge if needed.
2. Assess. `audit_events` records key issuance, sign-ins, failed sign-ins, sign-outs, feedback and indicator changes with request ids; API logs carry the same ids.
3. Notify. Users and, where required, the regulator. Message text is never stored, which limits what a breach can expose; say exactly what was.
4. Recover and review. Patch, redeploy from a clean build, write up the cause and add a test.

## Upgrades

`docker compose build && docker compose up -d --wait`. Migrations run first. CI upgrades an empty database to the head, downgrades it to the base and upgrades it again.
