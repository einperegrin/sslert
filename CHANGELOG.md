# Changelog

All notable changes to SSLert are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- **Certificate trust is now actually validated.** Untrusted chains,
  self-signed certificates and hostname mismatches were reported as
  valid because the checker never looked at the TLS verification result.
  They are now `valid: false` with `self_signed` / `untrusted_chain` /
  `hostname_mismatch` errors (cert metadata is still recorded).
- **Rate limiter bypass fixed.** The limiter keyed on the leftmost
  `X-Forwarded-For` entry, which the client controls; it now walks the
  chain from the socket peer to the right-most untrusted hop. Trusted
  proxies are configurable with `TRUSTED_PROXIES` (default
  `loopback,private`), so an extra proxy in front of nginx works too.
- **SSRF hardening for alert channels.** Webhook / Slack / ntfy requests
  no longer follow redirects, and the private-address check is re-applied
  to the addresses actually connected to (DNS-rebinding defence). TLS
  checks use the same guarded lookup (`private_address` error).
- **Channel credentials are write-only.** `secret` and Telegram
  `botToken` are no longer returned by the channels API (see
  `secretFields`); the synthetic default-email row no longer exposes
  `ALERT_EMAIL_TO`.
- The process now refuses to start with `AUTH_DISABLED=1` and
  `NODE_ENV=production` (previously every API call returned 500).
- Dependencies: 25 `npm audit` findings → 0.

### Changed
- **BREAKING (webhook receivers):** the HMAC signature now covers
  `"<timestamp>.<raw body>"` instead of the body alone, so a receiver that
  checks `X-SSLert-Timestamp` gets real replay protection. Update your
  verification code (see README → Webhook payload).
- `PATCH /api/domains/:id/channels/:id` merges `config` (omitted keys are
  kept, `null` removes a key) instead of replacing it.
- Domain-expiry lookups query the registrable domain
  (`api.example.co.uk` → `example.co.uk`, Public Suffix List) instead of
  the full hostname, which failed for every subdomain.
- Node.js ≥ 22.19 required; Docker images moved to Node 24 LTS and nginx
  1.30 (stable).
- Upgraded: zod 4, drizzle-orm 0.45, better-sqlite3 13, node-cron 4,
  resend 6, @hono/node-server 2, hono 4.13, vite 8, vitest 5,
  TypeScript 7, React 19.3 and the rest of the frontend toolchain,
  GitHub Actions to current releases. `@hono/zod-openapi` replaced by a
  direct dependency on `@asteasolutions/zod-to-openapi`; unused
  `drizzle-kit` removed.

### Added
- `check_failed` alert level: non-expiry check failures (untrusted /
  mismatched certificate, unreachable host) now alert. Deduplicated per
  error code, so one failure cannot hide a different one.
- `TRUSTED_PROXIES` env var; `NODE_EXTRA_CA_CERTS` documented for hosts
  signed by a private CA.
- `npm run test:network` (API workspace) for the live SSL.com checks;
  the default test run no longer needs network access.

### Fixed
- Alert dedup window no longer slides forever (deduped attempts were
  stored and re-armed the 24 h window on every check), and failed or
  skipped deliveries are retried hourly instead of being suppressed for
  24 h.
- Prometheus: `sslert_http_requests_total` is labelled with the matched
  route (was always `/api/*`); removed a request-duration middleware that
  never ran and the `sslert_db_query_duration_seconds` histogram it was
  the only (wrong) writer of.
- `npm run db:migrate` works again (it used drizzle-kit's migrator, which
  needs a journal this project never had).
- Graceful shutdown is bounded (idle keep-alive connections could block
  exit forever).
- E2E harness: `vite preview` was started from the repo root (404), the
  `SSLERT_E2E_WEB` variable was never set, and the spawned servers were
  never stopped.
- Route modules no longer open the real database at import time.

## [0.4.1] - 2026-06-18

Full code-review pass over v0.4.0. Every change below closes at least one
finding from the structured review (CRITICAL/HIGH/MEDIUM/LOW) produced
against `/workspace/sslert` on 2026-06-17.

### Security

- **CRITICAL — graceful shutdown in `src/index.ts:382-405`.** The HTTP server
  now `await server.close()` on SIGTERM/SIGINT, and the process installs
  `uncaughtException` / `unhandledRejection` handlers so a runaway promise
  rejection doesn't leave zombie containers. No-op `checksTotal.inc(.., 0)`
  removed.
- **CRITICAL — WHOIS SSRF guard in `services/whois.ts`.** `whoisServer` is
  now resolved through `isPrivateAddress()` before `createConnection`; a
  configuration pointing at `127.0.0.1`, `10.0.0.0/8`, or any RFC1918 range
  is rejected.
- **CRITICAL — IPv4-mapped IPv6 in `services/ssrf-guard.ts`.** The `::ffff:`
  prefix is now unwrapped and re-checked via `isPrivateIPv4` so the SSRF
  guard is symmetric across `dns.lookup` results from `node:net`.
- **HIGH — sanitized error responses.** `POST /api/domains` and
  `POST /api/domains/:id/check` now return `{error: "check_failed",
  requestId}` instead of the raw `err.message` (which leaked TLS details).
- **HIGH — error classification.** `services/checker.ts` now maps TLS
  codes (`ECONNRESET`, `CERT_HAS_EXPIRED`, `DEPTH_ZERO_SELF_SIGNED_CERT`,
  …) into stable short codes (`tls_timeout`, `self_signed`, …) for the
  `last_error` column.
- **MEDIUM — web client token.** `packages/web/src/lib/api.ts` now
  reads/writes the API token via `localStorage` and sends it as
  `Authorization: Bearer`. A new `ApiError` class carries the HTTP
  `status` and sanitizes non-JSON 502 responses from the nginx reverse
  proxy.
- **MEDIUM — Telegram Markdown → HTML.** `services/channels.ts` now uses
  `parse_mode: "HTML"` and escapes `<`, `>`, `&` before sending. Previous
  markup leaked raw characters into user-facing alerts.

### Correctness

- **CRITICAL — FK CASCADE.** `db/migrations/0000_init.sql` now declares
  `checks.domain_id`, `alerts.domain_id`, `alerts.check_id` with
  `ON DELETE CASCADE`. Deleting a domain no longer leaves orphaned rows.
- **CRITICAL — migration tracking.** `db/sqlmigrate.ts` introduces
  `__applied_migrations(filename, applied_at)` and applies via
  `INSERT OR IGNORE`; previously a failed migration could be re-run
  silently.
- **CRITICAL — AUTH_DISABLED hardened.** `middleware/auth.ts` now checks
  `=== "1"` strictly (no truthy non-`"1"` values) and throws if
  `NODE_ENV === "production"` is set while the bypass is on. This kills
  the latent "shipped with auth off" footgun.
- **HIGH — `cli/backup.ts` no longer reads via `as any`.** Replaced the
  drizzle `$count(table)` cast with `getRawSqlite().prepare("SELECT
  count(*) FROM …")`; manifest counts now flow through the same channel
  as `.backup()`. Test mock updated to expose `getRawSqlite`; new
  regression test asserts `checks=7, domains=3, alerts=11` round-trip.
- **HIGH — parallel channel dispatch.** `services/alerter.ts` now awaits
  channel senders via `Promise.allSettled`; alerts reach all configured
  channels even if one times out.

### Code health

- **MEDIUM — `errMessage()` helper.** New `services/util.ts` centralizes
  the `(error as Error).message` pattern (used in 9 places). DRY.
- **LOW — dead code removed.** `lib.d.ts` references cleaned up; unused
  `count()` helper deleted; redundant `lib/api.ts` re-export of
  `alertEmailTo` removed (server does not return that field).
- **LOW — README / docs.** `version` field in `manifest.json` now reads
  from `package.json` via `readVersionFromPackage()`, so the version is
  correct whether the CLI is invoked through `tsx`, `npm run`, or
  `node`. (Previously relied on `npm_package_version` env var, which
  `tsx` does not populate.)

### Tests

- `vitest`: **181 passed | 1 skipped** (was 175 + 1 skipped before this
  pass; +1 regression in `backup.test.ts`, +2 new positive-path checks
  in `channels.test.ts` and `index.config.test.ts`).
- `tsc --noEmit`: clean across both workspaces.
- `vite build`: clean.
- Two `as any` casts removed (`index.config.test.ts` `logger.level`,
  `channels.test.ts` `pino.symbols.streamSym`) and replaced with
  typed helpers backed by `pino.LevelWithSilent` and
  `pino.symbols.streamSym`.

## [0.4.0] - 2026-06-14

Backup/restore CLI (#13), OpenAPI 3.1 + Swagger UI (#14), Grafana
dashboard (#15), and HMAC-signed outbound webhooks (#12).

### Highlights

- **Backup & restore** — `npm run backup:create` produces a single
  `.tar.gz` containing the SQLite database, a redacted copy of `.env`,
  and a `manifest.json`. `backup:restore` rebuilds both with a single
  command.
- **OpenAPI 3.1 + Swagger UI** — `GET /api/openapi.json` exposes the full
  schema; `GET /api/docs` renders the Swagger UI for interactive
  exploration.
- **Grafana dashboard** — a ready-to-import
  `packages/api/grafana/sslert-dashboard.json` ships with the repo, plus
  scrape configs for Prometheus.
- **HMAC-signed webhooks** — every outbound webhook carries an
  `X-SSLert-Signature: sha256=…` header so receivers can verify the
  payload originated from your instance.

## [0.3.0] - 2026-06-10

Observability & operations: pino structured logging, Prometheus `/metrics`,
`/health` + `/health/ready` endpoints, rate-limiting, audit log table,
graceful shutdown, and Docker hardening.

### Highlights

- **Structured logging** — pino with redaction of `*_KEY`, `*_SECRET`,
  `*_TOKEN`, `*_PASSWORD`. `LOG_LEVEL=debug|info|warn|error|fatal`.
- **Prometheus metrics** — `GET /metrics` exports HTTP request duration
  histograms, check totals/result counters, alert-send totals per channel,
  rate-limit hits, audit-log writes, and a `sslert_last_*_timestamp_seconds`
  gauge for "when did we last successfully check / alert".
- **Health endpoints** — `/health` (liveness) and `/health/ready`
  (readiness, gated on DB + scheduler state).
- **Rate limiting** — `RATE_LIMIT_PER_MINUTE` (default 100) per IP on
  `/api/*`; `/health` and `/metrics` exempt.
- **Audit log** — every mutation (`domain.create`, `domain.delete`,
  `channel.upsert`, `token.create`, `token.revoke`, …) recorded with
  actor + IP + request id; pruned after `AUDIT_LOG_RETENTION_DAYS`
  (default 90).
- **Graceful shutdown** — `SIGTERM`/`SIGINT` await `server.close()` and
  install `uncaughtException` / `unhandledRejection` handlers so
  in-flight requests drain before the container stops.
- **Docker hardening** — read-only rootfs, `cap_drop: ALL` +
  `no-new-privileges:true`, dedicated unprivileged UID 10001, healthchecks
  on both services, no host port on the API (nginx reverse proxy only).

## [0.2.0] - 2026-06-09

Phase 2 hardening: API-token auth, SSRF/URL guards, Dockerfile hardening,
nginx CSP, retention pruning.

## [0.1.0] - 2026-06-01

Initial release. Single-domain SSL expiry monitor with email alerts.