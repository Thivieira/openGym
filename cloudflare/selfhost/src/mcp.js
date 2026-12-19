// Authenticated remote MCP (/mcp) inside the Worker. Reuses the upstream mcp/src tools and
// profile context; writes go through the Worker's own /api/token/* handlers without a loopback
// network request. OAuth connector sign-in is intentionally not claimed here (see docs).
import { createMcpHandler, isLegacyRequest, McpServer, WebStandardStreamableHTTPServerTransport } from '@modelcontextprotocol/server'
import { buildServer, VERSION } from '../../../mcp/src/server.js'
import { withProfile } from '../../../mcp/src/profile.js'
import { json, HttpError } from './http.js'
import { tokenAuth, readTokenData } from './sync.js'

const TOKEN_RE = /^ogt_[A-Za-z0-9_-]{43}$/
const MAX_BODY = 1024 * 1024
const METADATA_TTL_SECONDS = 60
const metadataHints = {
  'server/discover': { ttlMs: METADATA_TTL_SECONDS * 1000, cacheScope: 'private' },
  'tools/list': { ttlMs: METADATA_TTL_SECONDS * 1000, cacheScope: 'private' }
}

// HTTP 200 can carry an RPC error. Require the SDK's matching result hint too.
async function setCachePolicy(request, response) {
  response.headers.set('Cache-Control', 'no-store')
  const method = request.headers.get('MCP-Method')
  if (!Object.hasOwn(metadataHints, method) || response.status !== 200 ||
      !response.headers.get('content-type')?.startsWith('application/json')) return
  const rpc = await response.clone().json().catch(() => null)
  if (rpc?.error || rpc?.result?.cacheScope !== 'private' ||
      rpc.result.ttlMs !== metadataHints[method].ttlMs) return
  response.headers.set('Cache-Control', `private, max-age=${METADATA_TTL_SECONDS}, must-revalidate`)
  response.headers.append('Vary', 'Authorization, MCP-Method, MCP-Protocol-Version, Accept, Origin')
}

const rpcError = (status, message, headers = {}) => json(
  { jsonrpc: '2.0', error: { code: -32000, message }, id: null },
  status,
  { ...headers }
)

function allowedOrigins(cfg, env) {
  const raw = String(env.MCP_ALLOWED_ORIGINS || cfg.origin || '')
  return raw.split(',').map(s => s.trim().replace(/\/+$/, '')).filter(Boolean)
}

export async function handleMcp(repo, request, env, cfg, internalFetch) {
  if (!cfg.mcp) throw new HttpError(404, 'not found')
  const url = new URL(request.url)
  const path = url.pathname.replace(/\/+$/, '') || '/'
  if (path === '/mcp/health' || path === '/health') return json({ ok: true, version: VERSION })
  if (path !== '/mcp') return json({ error: 'not found' }, 404)
  const origin = request.headers.get('origin')
  if (origin && !allowedOrigins(cfg, env).includes(String(origin).replace(/\/+$/, ''))) {
    return rpcError(403, 'origin not allowed')
  }
  if (request.method !== 'POST') {
    return rpcError(405, 'POST only: this endpoint is stateless (no GET stream, no session to delete)', { Allow: 'POST' })
  }
  const auth = String(request.headers.get('authorization') || '')
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
  const ip = request.headers.get('cf-connecting-ip') || 'local'
  const DEFAULT_SCOPE = 'workouts:view plans:apply bodyweight:view offline_access'
  const unauthorized = why => rpcError(401, why, {
    'WWW-Authenticate': 'Bearer realm="openGym", error="invalid_token", error_description="sign in with openGym, or make a token in Settings, API tokens"'
      + (cfg.origin && cfg.apiTokens ? `, resource_metadata="${cfg.origin}/.well-known/oauth-protected-resource/mcp", scope="${DEFAULT_SCOPE}"` : '')
  })
  if (!TOKEN_RE.test(token)) {
    try { await repo.throttle('mcp-refused:' + ip, 30, 60) }
    catch (e) { return rpcError(429, 'too many refused requests, try again later', { 'Retry-After': String(e.extra?.retryAfter || 60) }) }
    return unauthorized(token ? 'that is not an openGym API token (ogt_...); a paired session is not taken here' : 'an openGym API token is needed (Authorization: Bearer ogt_...)')
  }
  let identity
  try { identity = await tokenAuth(repo, request) }
  catch (e) {
    if (e?.status !== 401) throw e
    try { await repo.throttle('mcp-refused:' + ip, 30, 60) }
    catch (e2) { return rpcError(429, 'too many refused requests, try again later', { 'Retry-After': String(e2.extra?.retryAfter || 60) }) }
    return unauthorized('openGym did not accept this token: revoked, expired, or the profile signed out everywhere')
  }
  const safeFetch = async (url, init) => {
    try { return await internalFetch(url, init) }
    catch (e) {
      return new Response(JSON.stringify({ error: 'internal MCP request failed' }), { status: 500, headers: { 'content-type': 'application/json' } })
    }
  }
  const user = { id: identity.user.id, name: identity.user.name || '' }
  const scopes = { ...identity.row.scopes }
  const makeServer = () => buildServer({
    Server: McpServer,
    // Only protocol metadata may be reused within the same authorization context.
    // Calls always authenticate, check current permissions and read fresh data.
    cacheHints: metadataHints,
    scopes,
    around: async (fn, name) => {
      let data
      try { data = await readTokenData(repo, identity) }
      catch { throw Object.assign(new Error('could not load the scoped profile'), { code: 'EAPI' }) }
      const api = { base: 'https://internal.local', token, fetchImpl: safeFetch }
      // Bulk plan writers own this fresh scoped document. Never shape it with UI
      // defaults or exercise merges before PUT. PUT independently rechecks auth and revision.
      if (name === 'apply_calendar_week' || name === 'apply_week_plan') {
        return withProfile({ user, scopes, api, state: null, planInput: data }, fn)
      }
      return withProfile({ user, scopes, api, state: data.state }, fn)
    }
  })
  try {
    const response = await serveProtocol(request, makeServer)
    await setCachePolicy(request, response)
    return response
  } catch (e) {
    if (e?.status && e.status < 500) return rpcError(e.status, e.message || 'bad request')
    return rpcError(500, 'internal error')
  }
}

// The SDK default legacy fallback streams SSE. Preserve JSON for existing clients.
// Modern requests carry MCP-Method and go straight to the strict SDK validator.
async function serveProtocol(request, makeServer) {
  const limits = { maxRequestBodySize: MAX_BODY }
  if (!request.headers.has('MCP-Method') && await isLegacyRequest(request, undefined, limits)) {
    const server = makeServer()
    const transport = new WebStandardStreamableHTTPServerTransport({
      ...limits, sessionIdGenerator: undefined, enableJsonResponse: true
    })
    try {
      await server.connect(transport)
      return await transport.handleRequest(request)
    } finally {
      await server.close()
    }
  }
  const handler = createMcpHandler(makeServer, { ...limits, legacy: 'reject' })
  try {
    return await handler.fetch(request)
  } finally {
    await handler.close()
  }
}
