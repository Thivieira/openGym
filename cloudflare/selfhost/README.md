# openGym on Cloudflare (optional self-host target)

Workers static assets + Worker API + D1 + private R2, preserving the upstream openGym UI,
languages, data formats, sync protocol and Docker deployment. This is an optional target
under `cloudflare/selfhost/`; the existing opengym.ch failover Worker stays in
`cloudflare/` untouched.

Full audit, baseline, compatibility matrix, limits and licence notes:
[docs/CLOUDFLARE.md](../../docs/CLOUDFLARE.md).

## Local setup (no Cloudflare account needed)

From the repository root:

```bash
npm --prefix frontend ci --ignore-scripts
npm --prefix mcp ci --ignore-scripts
npm --prefix cloudflare/selfhost ci

# Build frontend, stage the 180 px catalogue media, run preflight and Wrangler dry-run
cd cloudflare/selfhost
npm run build

# Create local D1 tables (state is stored under .wrangler/state)
npx wrangler d1 migrations apply DB --local --persist-to .wrangler/state --config wrangler.jsonc

# Run the local Worker at http://localhost:8787
npx wrangler dev --local --persist-to .wrangler/state --port 8787 \
  --var ORIGIN:http://localhost:8787 --var RP_ID:localhost \
  --config wrangler.jsonc
```

Before exposing an instance, set your own `ORIGIN`, `RP_ID`, Worker name, custom domain
and D1 `database_id` in `wrangler.jsonc`. Keep the R2 bucket private (no public `r2.dev`).
Local R2 emulation is automatic in Wrangler dev.

Optional first-run hardening: set `BOOTSTRAP_CODE` as a Wrangler secret, set
`FIRST_USER_ADMIN=1`, and keep `INVITE_ONLY=1`. The first passkey registration then needs
that bootstrap code and becomes admin/owner; later users register with single-use invites
created by the admin.

## Remote MCP and OAuth (local)

The Worker supports MCP 2026-07-28 discovery and stateless tool calls. Older
clients can still use the 2025 handshake and JSON responses. Each request
checks its bearer token, and both paths share the same scoped tool registry.

With `MCP=1` and `API_TOKENS=1` (the defaults), the local Worker at
`http://localhost:8787/mcp` serves the remote MCP tools and OAuth discovery under
`/.well-known/oauth-*` (plus `/api/oauth/*`). MCP clients that support OAuth can sign in with
PKCE; clients without OAuth can send `Authorization: Bearer ogt_…` from an API token. The
conversational tools include weekly plan preview/apply (`apply_week_plan`, revision and
idempotency checks), scheduled/partial workout logging (`log_workout`), safe corrections
(`update_workout`), attendance (`get_attendance`) and deterministic progression suggestions
(`suggest_progression`). See
[docs/MCP_REMOTE.md](../../docs/MCP_REMOTE.md) for the client flow and
[docs/CLOUDFLARE.md](../../docs/CLOUDFLARE.md) for the local demo and security details.

## Tests

```bash
npm test
```

The suite starts Wrangler's local runtime with a temporary D1/R2, synthetic passkeys, fake
states and synthetic media. It needs no Cloudflare credentials and never touches a deployed
resource. `mcp/` dependencies must be installed because the Worker imports the upstream
MCP tools.

## Migration from Docker ./data

```bash
node scripts/migrate-data.mjs --data /path/to/.openGym/data \
  --out /tmp/opengym-migration.sql --r2-manifest /tmp/opengym-r2.json

npx wrangler d1 execute DB --local --persist-to .wrangler/state \
  --file /tmp/opengym-migration.sql --config wrangler.jsonc

# For each object in /tmp/opengym-r2.json (example):
npx wrangler r2 object put opengym-media/media/<uid>/<hash>.<ext> \
  --file /path/to/uploads/<uid>/<hash>.<ext> --local --persist-to .wrangler/state \
  --content-type image/jpeg --config wrangler.jsonc
```

For a future remote deployment, replace `--local --persist-to ...` with `--remote` after
creating your own D1/R2 resources. Backups: `wrangler d1 export DB --remote --output backup.sql`
(plus a separate R2 object backup). See docs/CLOUDFLARE.md for unsupported features and
password-hash migration warnings.
