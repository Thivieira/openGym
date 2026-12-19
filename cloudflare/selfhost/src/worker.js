// Optional Cloudflare Workers target for upstream openGym.
// Static assets: env.ASSETS (built frontend + staged 180 px catalogue media).
// API: D1 documents + chunked states, private R2 media, passkeys/sessions, remote MCP.
// Patterns adapted from linyuchao123/OpenGym cloudflare/ (AGPL-3.0-or-later); upstream API
// compatibility and data shapes come from this repository's api/server.js.
import {
  HttpError, json, readBody, randomToken, sha256hex, cookieToken, originMatches
} from './http.js'
import { settings, mediaConfig } from './config.js'
import { Repository, cleanupExpired } from './repository.js'
import {
  AuthStore, handlePasskeyCeremony, sessionOf, publicUserForRepo
} from './auth.js'
import {
  forClient, putData, tokenApiRoute, sessionTokenRoute
} from './sync.js'
import { handleMedia } from './media.js'
import { handleAdmin } from './admin.js'
import { handleMcp } from './mcp.js'
import { handleOAuth, cleanupOAuth } from './oauth.js'
import { exerciseClip } from './exercise-media.js'

const APP_ORIGINS = new Set(['https://localhost', 'capacitor://localhost', 'http://localhost'])
const CSRF_EXEMPT = new Set([
  'POST /api/oauth/register', 'POST /api/oauth/token', 'POST /api/oauth/revoke',
  'POST /api/pair/redeem', 'POST /api/watch/redeem', 'POST /api/watch/box',
  'POST /api/oidc/app/redeem', 'PUT /api/token/data'
])
const PASSKEY_ROUTES = new Set([
  'POST /api/register/options', 'POST /api/register/verify',
  'POST /api/login/options', 'POST /api/login/verify'
])
const SIGN_IN_ROUTES = new Set([
  'POST /api/login/password', 'POST /api/register/password', 'POST /api/login/password-reset',
  'POST /api/device-link/options', 'POST /api/device-link/verify'
])
const AUTH_ROUTE_KEYS = new Set([
  'GET /api/account/passkeys', 'POST /api/account/passkeys/options', 'POST /api/account/passkeys/verify',
  'POST /api/account/passkeys/rename', 'DELETE /api/account/passkeys',
  'POST /api/account/device-link', 'POST /api/device-link/options', 'POST /api/device-link/verify',
  'POST /api/pair/create', 'POST /api/pair/redeem',
  'GET /api/account/password', 'POST /api/account/password', 'DELETE /api/account/password',
  'POST /api/account/email', 'DELETE /api/account/email',
  'POST /api/login/password', 'POST /api/register/password', 'POST /api/login/password-reset',
  'POST /api/account/delete', 'POST /api/logout', 'POST /api/logout/all', 'GET /api/inviter'
])
const MEDIA_KEYS = new Set(['PUT /api/media/{hash}', 'GET /api/media/{hash}', 'POST /api/media/missing', 'POST /api/media/sweep'])

function preflight(request, cfg) {
  const origin = request.headers.get('origin')
  const headers = new Headers()
  if (origin) {
    headers.set('Access-Control-Allow-Origin', origin)
    headers.set('Vary', 'Origin')
  }
  headers.set('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS')
  headers.set('Access-Control-Allow-Headers', 'Content-Type, Authorization, CF-Access-Client-Id, CF-Access-Client-Secret, X-OpenGym-Account, If-Match, Content-Encoding')
  headers.set('Access-Control-Max-Age', '86400')
  const pna = String(request.headers.get('access-control-request-private-network') || '').toLowerCase() === 'true'
    && APP_ORIGINS.has(origin)
  if (pna) headers.set('Access-Control-Allow-Private-Network', 'true')
  void cfg
  return new Response(null, { status: 204, headers })
}

function csrfOk(request, key, cfg) {
  const method = request.method
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true
  if (CSRF_EXEMPT.has(key)) return true
  const auth = request.headers.get('authorization') || ''
  const hasBearer = auth.startsWith('Bearer ') && !cookieToken(request, cfg)
  if (hasBearer && !PASSKEY_ROUTES.has(key) && !SIGN_IN_ROUTES.has(key)) return true
  const site = request.headers.get('sec-fetch-site')
  if (site) return site === 'same-origin' || site === 'none'
  const origin = request.headers.get('origin')
  if (!origin) return true
  return originMatches(origin, cfg.origin)
}

function routeKey(request, url) {
  const method = request.method
  const p = url.pathname
  if (method === 'GET' && p === '/api/data') return 'GET /api/data'
  if (method === 'GET' && p === '/api/data/rev') return 'GET /api/data/rev'
  if (method === 'PUT' && p === '/api/data') return 'PUT /api/data'
  const media = /^\/api\/media\/([0-9a-f]{64})$/.exec(p)
  if (media) return method + ' /api/media/{hash}'
  return method + ' ' + p
}

async function internalFetchFor(repo, cfg) {
  return async (url, init = {}) => {
    const target = new URL(url)
    if (target.origin !== 'https://internal.local' || !target.pathname.startsWith('/api/token/')) {
      throw Object.assign(new Error('internal MCP fetch refused: ' + url), { code: 'EAPI' })
    }
    const headers = new Headers(init.headers || {})
    if (init.body && !headers.has('content-type')) headers.set('content-type', 'application/json')
    const method = init.method || 'GET'
    const initReq = {
      method,
      headers,
      ...(init.body !== undefined && init.body !== null && method !== 'GET' && method !== 'HEAD' ? { body: init.body } : {}),
      ...(init.signal ? { signal: init.signal } : {})
    }
    const req = new Request('https://internal.local' + target.pathname + target.search, initReq)
    const key = req.method + ' ' + target.pathname
    try {
      return await tokenApiRoute(repo, req, cfg, key, target)
    } catch (e) {
      if (e && typeof e.status === 'number') return json({ error: e.message, ...(e.code ? { code: e.code } : {}), ...(e.extra || {}) }, e.status, e.headers || {})
      throw e
    }
  }
}

async function handleRequest(request, env, ctx) {
  const url = new URL(request.url)
  const raw = /^[a-z]+:\/\/[^/]*(\/[^?#]*)?/i.exec(request.url)
  const sent = raw?.[1] || '/'
  if (sent !== url.pathname) return json({ error: 'bad request' }, 400)

  const cfg = settings(env, request)
  const origin = request.headers.get('origin')

  if (request.method === 'OPTIONS') return preflight(request, cfg)
  if (url.pathname.startsWith('/exercise-media/clip/')) return exerciseClip(request, env.ASSETS)

  if (!url.pathname.startsWith('/api/') && !url.pathname.startsWith('/mcp') && !url.pathname.startsWith('/.well-known/')) {
    if (!env.ASSETS) return new Response('Not found', { status: 404 })
    return env.ASSETS.fetch(request)
  }

  let response
  try {
    if (!env.DB) throw new HttpError(503, 'database not configured')
    const repo = new Repository(env.DB)
    const key = routeKey(request, url)

    if (url.pathname === '/mcp' || url.pathname === '/mcp/health' || url.pathname === '/mcp/') {
      const internalFetch = await internalFetchFor(repo, cfg)
      response = await handleMcp(repo, request, env, cfg, internalFetch)
    } else if (url.pathname.startsWith('/.well-known/')) {
      response = await handleOAuth(repo, request, env, cfg, url)
    } else if (!csrfOk(request, key, cfg)) {
      if ((request.headers.get('authorization') || '').startsWith('Bearer ') && !cookieToken(request, cfg)) {
        response = json({ error: 'not signed in' }, 401)
      } else {
        response = json({ error: 'cross-origin request refused', code: 'origin-mismatch', expected: cfg.origin }, 403)
      }
    } else if (key === 'GET /api/health') {
      const row = await env.DB.prepare('SELECT COUNT(*) AS n FROM documents WHERE scope=? AND id LIKE ?').bind('auth', 'user:%').first()
      await env.DB.prepare('SELECT 1 AS ok').first()
      response = json({ ok: true, users: Number(row?.n) || 0, writable: true, hosting: 'cloudflare' })
    } else if (key === 'GET /api/config') {
      const session = await sessionOf(repo, request, cfg)
      response = json({
        invite_only: cfg.inviteOnly,
        allow_guest: cfg.allowGuest,
        signed_in: !!session,
        ...(cfg.passwordLogin ? { password_login: true } : {}),
        ...(session ? { gzip_body: true } : {}),
        ...(cfg.apiTokens && session ? { api_tokens: true, ...(cfg.mcp ? { mcp: true } : {}) } : {}),
        ...(cfg.defaultLang ? { default_lang: cfg.defaultLang } : {}),
        ...(cfg.media.enabled ? { media: mediaConfig(cfg.media) } : {}),
        ...(session ? { coach: null } : {}),
        hosting: 'cloudflare',
        cloudflare: { mediaStore: cfg.media.enabled ? 'r2' : 'none', d1: true, mcp: cfg.apiTokens && cfg.mcp, passwordLogin: cfg.passwordLogin }
      })
    } else if (key === 'GET /api/me') {
      const session = await sessionOf(repo, request, cfg)
      if (!session) {
        response = json({ error: 'not signed in' }, 401)
      } else {
        const user = session.user
        const renew = session.bearer && (session.session.exp - Date.now()) < cfg.sessionDays * 86400000 / 2
        let token
        if (renew) {
          token = randomToken(32)
          const hash = await sha256hex(token)
          await repo.putDocument('auth', 'session:' + hash, JSON.stringify({
            uid: user.id, sv: user.sv || 0, exp: Date.now() + cfg.sessionDays * 86400000, created: Date.now(), native: true
          }))
        }
        const pub = await publicUserForRepo(repo, cfg, user)
        response = json({ user: pub, ...(token ? { token } : {}) })
      }
    } else if (url.pathname.startsWith('/api/token/') && cfg.apiTokens &&
      ['GET /api/token/me', 'GET /api/token/data', 'GET /api/token/data/rev', 'PUT /api/token/data'].includes(key)) {
      response = await tokenApiRoute(repo, request, cfg, key, url)
    } else if (url.pathname.startsWith('/api/oauth/')) {
      response = await handleOAuth(repo, request, env, cfg, url)
    } else if ((key === 'GET /api/tokens' || key === 'POST /api/tokens' || key === 'POST /api/tokens/revoke') && cfg.apiTokens) {
      const store = await AuthStore.open(repo, request, cfg)
      store.mediaBucket = env.MEDIA
      response = await sessionTokenRoute(store, key, cfg)
      if (!response) response = json({ error: 'not found' }, 404)
    } else if (PASSKEY_ROUTES.has(key)) {
      response = await handlePasskeyCeremony(repo, request, cfg, key)
    } else if (AUTH_ROUTE_KEYS.has(key)) {
      const store = await AuthStore.open(repo, request, cfg)
      store.mediaBucket = env.MEDIA
      response = await store.handle(key, url)
      if (!response) response = json({ error: 'not found' }, 404)
    } else if (key === 'GET /api/data') {
      const session = await sessionOf(repo, request, cfg)
      if (!session) response = json({ error: 'not signed in' }, 401)
      else {
        const { state } = await repo.readStateWithMeta(session.user.id)
        response = json({ state: forClient(state), rev: state?._rev || 0 })
      }
    } else if (key === 'GET /api/data/rev') {
      const session = await sessionOf(repo, request, cfg)
      response = session ? json(await repo.readStateRev(session.user.id)) : json({ error: 'not signed in' }, 401)
    } else if (key === 'PUT /api/data') {
      const session = await sessionOf(repo, request, cfg)
      if (!session) response = json({ error: 'not signed in' }, 401)
      else {
        const body = await readBody(request, { gzip: true })
        const again = await sessionOf(repo, request, cfg)
        if (!again || again.user.id !== session.user.id) response = json({ error: 'not signed in' }, 401)
        else {
          const done = await putData(repo, session.user, body)
          response = json(done.body, done.status)
        }
      }
    } else if (MEDIA_KEYS.has(key) && cfg.media.enabled) {
      const session = await sessionOf(repo, request, cfg)
      response = await handleMedia(repo, request, cfg, env, key, url, session?.user || null)
    } else if (key === 'POST /api/activity') {
      const session = await sessionOf(repo, request, cfg)
      if (!session) response = json({ error: 'not signed in' }, 401)
      else { await readBody(request); response = json({ ok: true }) }
    } else if (url.pathname.startsWith('/api/admin/')) {
      const store = await AuthStore.open(repo, request, cfg)
      store.mediaBucket = env.MEDIA
      response = await handleAdmin(store, key, url, env)
      if (!response) response = json({ error: 'not found' }, 404)
    } else {
      response = json({ error: 'not available on the Cloudflare deployment', code: 'not-available' }, 404)
    }
  } catch (e) {
    if (e instanceof HttpError || (e && typeof e.status === 'number')) {
      const status = e.status || 500
      const headers = e.headers || {}
      response = json({
        error: e.message,
        ...(e.code ? { code: e.code } : {}),
        ...(e.extra || {})
      }, status, headers)
      if (status === 429 && e.extra?.retryAfter && !headers['Retry-After']) {
        response.headers.set('Retry-After', String(e.extra.retryAfter))
      }
    } else {
      console.error('Cloudflare request failed', e?.name || e)
      response = json({ error: 'server error' }, 500)
    }
  }

  if (origin) {
    const out = new Response(response.body, { status: response.status, statusText: response.statusText, headers: response.headers })
    out.headers.set('Access-Control-Allow-Origin', origin)
    out.headers.append('Vary', 'Origin')
    return out
  }
  return response
}

export default {
  async fetch(request, env, ctx) {
    return handleRequest(request, env, ctx)
  },
  async scheduled(event, env, ctx) {
    if (!env.DB) return
    const repo = new Repository(env.DB)
    ctx.waitUntil(Promise.all([
      cleanupExpired(env.DB, event.scheduledTime || Date.now()),
      cleanupOAuth(repo, event.scheduledTime || Date.now())
    ]).catch(e => console.error('cleanup failed', e?.message || e)))
  }
}

export { handleRequest }
