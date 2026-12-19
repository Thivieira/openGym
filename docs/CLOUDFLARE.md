# Cloudflare self-host target

This document records the baseline, reference diff, compatibility matrix, licence/media
constraints, limits audit, local commands and upstream sync/CI strategy for the optional
Cloudflare deployment target in `cloudflare/selfhost/`.

No cloud deployment, real accounts or health data, paid resources or publication were used
for this work. Everything below was verified with local emulation and synthetic fixtures.

## Baseline inspected

- Upstream checkout: `DuarteSantos8/openGym` main at
  `1160bc003c7f568482331a089dcba18e6a472036` (release 1.4.7), isolated branch
  `cloudflare-port` based on `upstream/main`.
- Reference fork inspected: `linyuchao123/OpenGym` main at
  `ae3b9804b733338b94388eec50370b39d894ea5b` (AGPL-3.0-or-later derivative of upstream).
- Baseline local results before changes (Node v26.13.0, npm 11.20.0):
  - `api npm test`: 1177 pass, 0 fail.
  - `mcp npm test`: 218 pass isolated (one cache test timed out once under heavy parallel load,
    then passed on its own).
  - `frontend npm run typecheck`: pass.
  - `frontend npm run build`: pass.
  - CI checks: 29 locales in sync, 6070 keys each, 5022 source strings present, catalogue
    5632 up to date, coach assets and API docs in check.
  - `frontend npm test`: 11904 pass, 2 pre-existing failures in
    `src/components/StreakCalendar.test.jsx` (unrelated to this work; frontend was not
    modified).

## Diff against the Chinese reference fork

The fork adds a Chinese-first UI, nutrition, AI planning, community and social features. Its
Cloudflare implementation depends on fork-only tables, routes and `api/shared/*` modules, so
it cannot be dropped into upstream and it must not drive the product UI. This port keeps the
upstream UI, 29 locale packs, state document format, progression, sync-merge and Docker mode.

Reused/adapted under AGPL-3.0-or-later with attribution in `cloudflare/selfhost/NOTICE.md`:
D1 optimistic concurrency trigger pattern, private R2 media/quota/GC patterns, WebCrypto
PBKDF2 password strategy, static-asset Range helper for catalogue clips, synthetic WebAuthn
test helper and preflight ideas.

Deliberately not reused: Chinese UI/locales, lifestyle/community/AI tables and routes, fork
multi-use invite semantics (upstream single-use invites are preserved), fork's new
`/api/uploads/*` multipart API (upstream clients use `PUT /api/media/{hash}`; that contract
is preserved).

Upstream edits are minimal and modular: new `cloudflare/selfhost/` tree (including D1-backed
OAuth for remote MCP in `src/oauth.js`, reusing upstream `api/oauth.js` and `api/tokens.js`), plus
`mcp/src/profile.js`, new `mcp/src/{association,plan-tools}.js` and small import/tool changes in
`mcp/src/{state,tools,server,routine-tools,write-tools,api-client}.js` so the MCP tools can run
without `node:fs` in Workers and expose the conversational plan/workout tools (`apply_week_plan`,
`update_workout`, `suggest_progression`, `get_attendance`). `api/oauth.js` now takes its Node CIMD
fetch via injection so the Worker shares its protocol functions. `api/tokens.js` categorizes
`mcpOps` (idempotency records) under Plans. The Docker API, frontend UI, catalogue and media are
otherwise unchanged.

## Compatibility matrix

| Area | Status on Cloudflare target | Notes |
| --- | --- | --- |
| Upstream UI, locales, PWA assets | Supported | Serves built `frontend/dist` as static assets, SPA fallback. |
| Catalogue 180 px stills/clips | Supported | Staged from `catalogue/media`; clip Range shim for Safari probes. 180 px only. |
| Health/config | Supported | Upstream shape plus `hosting:"cloudflare"` and `cloudflare` diagnostics. |
| Passkey register/login, add/rename/remove passkey | Supported | `@simplewebauthn/server`, WebCrypto, D1 challenges; last-way-in rule kept. |
| Sessions, logout, logout all | Supported | Opaque random session tokens hashed in D1; HttpOnly cookie, `__Host-` on HTTPS, `SameSite=Lax/Strict`, 90-day default; browser cookie cannot be replayed as Bearer. Existing Docker sessions must sign in again. |
| Device link (same account / admin recovery) | Supported | Upstream `api/device-link.js` rules; recovery codes work from admin dashboard. |
| Native mobile pairing | Supported at API level | `/api/pair/create` + `/api/pair/redeem`, Bearer token renewal on `/api/me`, CORS for Capacitor origins, PNA preflight; verified with synthetic WebAuthn and Bearer sync. Real iPhone/Android build not run here. |
| Optional password login/register/change/delete/reset | Supported with hash change | PBKDF2-SHA-512 (100k, WebCrypto) instead of Node scrypt. Existing Docker scrypt hashes are not verified; reset password or keep passkeys. |
| Profile sync `GET/PUT /api/data`, `/api/data/rev` | Supported | `baseRev`/`baseWid` conditional writes, gzip 5 MiB cap, empty/null/array validation, `active` stripped, upstream `sync-stamps.js` `stampPut`, `_wids` 50, atomic D1 batch with chunked state up to 5 MiB. |
| Export/import | Supported | Owner JSON `GET /api/admin/export` / `POST /api/admin/import` (auth rows, states, media metadata; R2 bytes separate). Docker `DATA_DIR` SQL migration script included. |
| Admin users, invites, disable/delete/role/owner, audit | Supported | Upstream permission rules; `ADMIN_DATA_VIEW` off by default; audit is stored in D1 with retention. |
| Media uploads (custom exercises, photos, videos, sounds, avatars) | Supported via private R2 | Upstream `/api/media/*` contract, magic-byte sniff, MP4/MOV box/duration check, quota, missing/sweep. Single PUT is buffered in Worker memory; default video cap 25 MiB (upstream default 100 MiB) to fit Worker limits; configurable via env. No multipart API (upstream frontend does not use one). |
| API tokens and remote MCP | Supported | `/api/tokens`, scoped `/api/token/*`, stateless JSON `POST /mcp` with `Authorization: Bearer ogt_...`; upstream MCP read/write tools including weekly plan preview/apply with revision/idempotency checks, scheduled/partial workout logging, workout correction, attendance and deterministic progression suggestions work through D1; scopes enforced on both sides. |
| Live presence heartbeat `/api/activity` | Partial | Accepted and returns ok; presence is not stored, so admin live workout view is empty. |
| Web Push (`/api/push/*`), reminders, rest timers | Not supported | Routes absent, config omits push. Migrated push rows are preserved inert. |
| AI Coach | Not supported | Config returns `coach:null` for signed-in users; `/api/coach/*`, `/api/admin/coach/*` are not available. |
| OIDC sign-in / provider linking | Not supported | No OIDC routes/config. |
| OAuth connector sign-in for MCP (`/api/oauth/*`, discovery) | Supported | `/.well-known/oauth-authorization-server`, `openid-configuration`, `oauth-protected-resource(/mcp)`, dynamic client registration, CIMD (public https fetch only), PKCE S256 authorize/consent/approve/deny, authorization_code + rotating refresh_token, RFC 7009 revoke. Clients and pending requests live in D1; codes are stored as SHA-256 hashes and `ogt_` tokens are minted only at exchange; no live token/secret is stored in a pending/code row. Requires `MCP=1` and `API_TOKENS=1`. |
| Calendar feed, Watch relay (Zepp/Wear/Apple/Garmin), Wrapped push | Not supported | `/api/calendar*`, `/api/watch/*`, watch pairing/tokens not ported. |
| Integrations (webhooks, Strava, Health, WebDAV) | Not supported | Config omits integrations. |
| Trainers, gyms, shared library, community | Not supported | Upstream optional features remain absent; product UI is unchanged. |
| Admin live data view / audit | Partial | `ADMIN_DATA_VIEW=1` supports drill-down with media refs stripped; presence and push counts stay off. |
| Docker deployment | Unchanged | `docker compose up -d --build` and Node API remain the default upstream path. |
| Upstream scrypt hashes in migrated data | Partial by design | Users with passkeys keep working. Password-only accounts with scrypt hashes need an admin password reset/recovery code. |

Unsupported API routes return JSON 404 `{ "error": "not available on the Cloudflare deployment", "code": "not-available" }`.

## Licence and media constraints

- openGym is AGPL-3.0-or-later. LICENSE, NOTICE.md and the upstream attribution are preserved.
  Code informed by the reference fork is AGPL-compatible and attributed in
  `cloudflare/selfhost/NOTICE.md` and source headers; do not remove notices.
- Exercise stills/animations are licensed from Gym visual, not AGPL. Only the 180 px files in
  `catalogue/media` may be in this repository, CI, the web image, demo or self-hosted server.
  Cloudflare staging copies only those files and `catalogue/media/NOTICE.md`. Never stage or
  upload larger files to static assets, R2 or an AI tool. User uploads in private R2 are
  private account data, served only through authenticated owner-scoped routes.
- The Chinese fork's UI, docs, demo videos and media were not copied.

## D1 row size and Workers CPU audit

- D1 documented row limit is 2 MB (verify current limits at Cloudflare docs before relying on
  them). The schema keeps rows well below it: auth JSON documents are capped at 1 MiB;
  profile state is split into 128 KiB UTF-16 chunks (at most roughly 384 KiB UTF-8 per row,
  never splitting surrogate pairs), so a 5 MiB state is at most about 40 chunk rows plus one
  metadata row. A sync write is one D1 batch: one revision check, delete old chunks, insert new
  chunks, upsert metadata, delete check row (under 50 statements), so concurrent writes fail
  atomically with 409 rather than mixing chunks.
- Media bytes are never stored in D1. Only metadata (owner, hash, mime, ext, size, R2 key) is
  in D1; R2 holds the private bytes. Uploads are capped by per-kind limits and quota; the
  Worker buffers a single PUT before SHA-256/sniff, so the default 25 MiB video cap is the
  Worker-safe limit under the 128 MB memory and 100 MB request limits. Raising it on a free
  plan is not recommended.
- D1 row-read cost: profile GET/PUT reads only metadata plus chunks; media routes read one
  metadata row; token routes read one user and one token row; auth/admin/MCP-auth routes load
  the auth document scope (users, credentials, invites, links, tokens, sessions) to keep
  multi-record operations atomic. Sessions are capped at 20 per profile and expired rows are
  removed by the hourly Cron trigger, so auth rows stay bounded for a personal instance.
- Workers Free plan reference limits (check current Cloudflare docs): 100,000 requests/day,
  10 ms CPU per invocation, 128 MB memory, 3 MB compressed Worker script, 20,000 static asset
  files. This build's Worker dry-run was 4,199.60 KiB uncompressed / 738.39 KiB gzipped; assets
  were 13,366 files with 13,108 staged 180 px media files. Static assets are free/unmetered.
- CPU hotspots: passkey verification is native WebCrypto ECDSA/Ed25519; media hashing is native
  WebCrypto SHA-256 but buffers uploads; optional password login uses WebCrypto PBKDF2
  100,000 SHA-512 iterations (may be CPU-heavy on the 10 ms free-plan budget, so keep
  `PASSWORD_LOGIN=0` unless on a paid plan or if you accept the risk); MCP imports the
  upstream 5,632-exercise catalogue (~4.2 MB uncompressed bundle) and `search_exercises`
  scans it in JS. Local functional tests pass; production CPU should be re-measured on the
  chosen plan. The hourly Cron trigger does only expired-row cleanup and is not required for
  requests.
- D1/R2 free-tier allowances are not billing caps. R2 storage/ops and any future AI provider
  can cost money; this target adds no paid binding (no Durable Objects, Queues, Workflows,
  Containers, Workers AI, Vectorize or Browser Rendering) and uses one Worker, one D1
  database, one private R2 bucket and an hourly Cron.

## Local commands that were run

```bash
# Baseline (upstream)
(cd api && npm test)
(cd mcp && npm test)
(cd frontend && npm run build && npm run typecheck && npm test)
(cd frontend && node scripts/check-locales.mjs && node scripts/check-source-strings.mjs --strict)
node scripts/catalogue/build.mjs --check
node scripts/build-coach-assets.mjs --check
node scripts/build-api-docs.mjs --check

# Cloudflare target
npm --prefix cloudflare/selfhost install
(cd cloudflare/selfhost && npm run build)
(cd cloudflare/selfhost && npm test)
```

Migration from an existing Docker data directory:

```bash
cd cloudflare/selfhost
node scripts/migrate-data.mjs --data /path/to/data \
  --out /tmp/opengym-migration.sql --r2-manifest /tmp/opengym-r2.json
npx wrangler d1 execute DB --local --persist-to .wrangler/state \
  --file /tmp/opengym-migration.sql --config wrangler.jsonc
# upload each manifest object to the private bucket:
npx wrangler r2 object put opengym-media/<key> --file <file> --local \
  --persist-to .wrangler/state --content-type <mime> --config wrangler.jsonc
```

Remote deployment steps are intentionally not run here. When ready, create your own D1 and
private R2 resources, replace `database_id`, `bucket_name`, `ORIGIN`, `RP_ID` and the route,
apply migrations with `wrangler d1 migrations apply DB --remote`, and import data with
`--remote`. Backups: `wrangler d1 export DB --remote --output backup.sql`; R2 needs its own
object backup. Never commit exports or secrets.

## Local remote MCP demo (no Cloudflare account)

The Worker test suite spins up `wrangler dev --local` with synthetic D1/R2 and exercises the full
flow at an ephemeral `http://localhost:<port>` (the default `npm run dev` address is
`http://localhost:8787`). To try it yourself, apply migrations and start the local Worker as in
[cloudflare/selfhost/README.md](../cloudflare/selfhost/README.md), then:

```bash
cd cloudflare/selfhost
npm test   # includes OAuth + full conversational flow against local Wrangler/D1
```

The flow demonstrated by the `conversational workout management through Worker MCP` subtest and
the `remote MCP OAuth` subtest:

1. **Discovery/OAuth:** `GET /.well-known/oauth-protected-resource/mcp` returns `resource:
   <origin>/mcp`; `/api/oauth/register` returns a client id; `/api/oauth/authorize` parks a PKCE
   S256 request and redirects to `/<origin>/#/connect/<id>`; `/api/oauth/request` +
   `/api/oauth/approve` return a one-time code; `/api/oauth/token` exchanges it for an `ogt_…`
   access token (and rotating refresh token); `/api/oauth/revoke` ends it. A revoked or wrong
   token gets `401` and a `WWW-Authenticate` pointer to the discovery document.
2. **Create plan preview/apply:** `apply_week_plan` with `dry_run: true` returns the new routine
   and weekday changes while the profile revision and state stay identical; applying the same
   body with an `expected_revision` and `idempotency_key` writes one revision atomically, replaying
   the key returns `idempotent_replay: true` with no second write, and an invalid batch writes
   nothing.
3. **Fetch:** `list_routines` / `get_week_plan` return the created routine id, weekdays and
   revision.
4. **Log:** `log_workout` on the scheduled weekday associates the session with that routine even
   when only a subset of the routine's exercises was logged, returns `partial: true`, preserves
   the actual sets/weights/RIR, and counts attendance; repeating the same description returns
   `duplicate: true` with one workout in state.
5. **Confirm/correct:** `list_workouts`/`get_workout` show the association and actual data;
   `get_attendance` reports one partial session for the routine; `update_workout` previews then
   applies a corrected set against the seen revision (keeping the workout id) and refuses a stale
   revision; `suggest_progression` returns identical deterministic, optional suggestions on repeat.

A manual MCP client can use an API token from Settings → API tokens with
`Authorization: Bearer ogt_…` at `http://localhost:8787/mcp`, or run the OAuth flow as above.
Local `http://localhost` is accepted for development; a hosted connector needs public https.

## Verified results in this workspace

- `cloudflare/selfhost npm run build`: pass. Frontend built, 13,108 180 px catalogue media
  files staged, preflight passed, Wrangler dry-run passed. Worker bundle: 4,283.15 KiB
  uncompressed / 758.83 KiB gzipped; 13,366 static asset files.
- `cloudflare/selfhost npm test`: 18 pass, 0 fail (12 integration subtests covering auth, pairing,
  sync/gzip/race, permissions, media/R2, password, account deletion, tokens/MCP, MCP OAuth
  discovery/DCR/PKCE/token/refresh/revoke, and the full week-plan preview/apply -> fetch -> log
  -> history/correction flow through local Worker/D1; one Docker DATA_DIR migration test; four
  media/settings/sync unit tests).
- `cloudflare/worker.test.mjs` (existing failover Worker): 7 pass, 0 fail.
- `mcp npm test`: 230 pass when run on its own (includes new plan/workout-edit tests); the
  pre-existing #653 state-cache timeout can appear under simultaneous heavy parallel load, same
  as baseline.
- `frontend npm run typecheck`: pass. API tests, frontend build and catalogue/locale/API-doc
  checks were also run on the baseline.
- Browser smoke test at `http://localhost:8788` (Wrangler local, synthetic local D1/R2,
  built upstream UI with staged 180 px media): initial sign-in screen rendered in English
  with title `openGym`, no console or page errors; clicking `Continue without account`
  reached `/#/home` and rendered the upstream home screen with the guest-mode banner and no
  browser errors. Screenshots were kept in `/tmp/opencode/smoke-home.png` and
  `/tmp/opencode/smoke-guest.png` (not committed). No cloud deployment was performed.

Remaining blockers / explicit gaps: real-device mobile/watch validation, Web Push and
scheduled reminders, AI Coach, OIDC, integrations, trainers/library and community features are
not ported; OAuth was verified locally through HTTP/D1, not against hosted Claude/ChatGPT/Gemini
connector endpoints; upstream scrypt password hashes need resetting; free-plan 10 ms CPU should
be re-measured for password login, OAuth hashing and MCP search on the real plan.

## Upstream sync and CI strategy

- Keep this port isolated in `cloudflare/selfhost/` and keep the `mcp/` profile extraction
  minimal so upstream changes can be merged by rebasing `cloudflare-port` on
  `upstream/main`. Do not set up automatic merges of unreviewed upstream changes: upstream
  commits are fetched/reviewed manually, then rebased; the compatibility tests and media
  checks are the gate for compatibility claims.
- Suggested CI job (manual review required before enabling in the upstream workflow):
  run on pull requests touching `cloudflare/selfhost/**`, `mcp/src/**`, `api/sync-stamps.js`
  or `frontend/src/lib/**`: install Node 22+ (CI uses Node 26), run
  `npm --prefix frontend ci --ignore-scripts`, `npm --prefix mcp ci --ignore-scripts`,
  `npm --prefix cloudflare/selfhost ci`, then
  `cd cloudflare/selfhost && npm test` and `npm run build`. No deploy step and no Cloudflare
  secrets are needed. Add the job as a separate check; do not let Renovate or sync bots merge
  it automatically.
- Keep `api/sync-stamps.js`, `api/passkeys-store.js`, `api/device-link.js`,
  `api/tokens.js`, `api/password.js` and `mcp/src/*` imports in sync with upstream; rerun
  `npm --prefix mcp test` after any MCP refactor.
