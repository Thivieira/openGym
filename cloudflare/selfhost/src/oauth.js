// MCP connector OAuth 2.1 (discovery, dynamic client registration, CIMD, PKCE authorize,
// consent, authorization_code + refresh_token, RFC 7009 revoke) backed by D1.
//
// The protocol rules themselves are upstream api/oauth.js; this module only persists its
// clients, pending consent requests and single-use codes in D1 (scope "oauth") so a sign-in
// works across Worker isolates, and defers creating the scoped ogt_ token until the code is
// exchanged so no live bearer or refresh token is ever stored in a pending/code document.
import crypto from 'node:crypto'
import * as oauth from '../../../api/oauth.js'
import {
  createToken, findToken, revokeTokens, cleanTokenScopes, grantsNothing,
  TOKEN_CATEGORIES, TOKEN_DAYS, DEFAULT_DAYS, ScopeError
} from '../../../api/tokens.js'
import { AuthStore } from './auth.js'
import {
  HttpError, json, text, readBody, readFormOrJson, randomToken, sha256hex, clientIp
} from './http.js'
import { audit } from './audit.js'

const CLIENT_IDLE_MS = 90 * 86400000
const REFRESH_PREFIX = 'ogr_'

const oauthJson = (status, body) => json(body, status, { Pragma: 'no-cache' })
const redirect = location => new Response(null, { status: 302, headers: { Location: location, 'Cache-Control': 'no-store' } })
const errorText = (status, message) => new Response(message, {
  status, headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' }
})

function withQuery(base, params) {
  const u = new URL(base)
  for (const [k, v] of Object.entries(params || {})) if (v != null) u.searchParams.set(k, v)
  return u.toString()
}

// The CIMD document comes only from the public internet. Literal addresses are already refused
// by oauth.isCimdId; this also refuses local names and never follows a redirect.
async function fetchCimd(url) {
  const u = new URL(url)
  const host = u.hostname.toLowerCase()
  if (u.protocol !== 'https:' || !oauth.isCimdId(url) || host === 'localhost' || host.endsWith('.localhost')
    || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('not a public client metadata address')
  }
  const res = await fetch(url, {
    headers: { Accept: 'application/json', 'User-Agent': 'openGym' },
    redirect: 'manual', signal: AbortSignal.timeout(5000)
  })
  if (res.status !== 200) throw new Error('HTTP ' + res.status)
  const raw = await res.text()
  if (raw.length > 5120) throw new Error('larger than 5 KB')
  try { return JSON.parse(raw) } catch { throw new Error('not JSON') }
}

const isCodeHash = s => /^[0-9a-f]{64}$/.test(String(s || ''))
const safeEqual = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b))
  return x.length === y.length && crypto.timingSafeEqual(x, y)
}
const b64sha = v => crypto.createHash('sha256').update(String(v)).digest('base64url')
const rsha = v => crypto.createHash('sha256').update('opengym-refresh:' + v).digest('hex')

async function loadClients(repo, now = Date.now()) {
  const row = await repo.read('oauth', 'clients')
  const all = Array.isArray(row?.clients) ? row.clients.filter(c => c && typeof c.id === 'string') : []
  const clients = all.filter(c => now - (c.used || c.created || 0) < CLIENT_IDLE_MS)
  return { oauthClients: clients }
}

async function saveClients(repo, db) {
  await repo.putDocument('oauth', 'clients', JSON.stringify({ clients: db.oauthClients || [] }))
}

async function loadPending(repo, now = Date.now()) {
  const { results } = await repo.db.prepare("SELECT id,body FROM documents WHERE scope='oauth' AND id LIKE 'req:%'").all()
  const pending = new Map()
  for (const row of results) {
    let v
    try { v = JSON.parse(row.body) } catch { continue }
    const id = row.id.slice(4)
    if (!v || typeof v.id !== 'string' || now - (v.at || 0) > oauth.REQUEST_TTL_MS) {
      await repo.deleteDocument('oauth', row.id).catch(() => {})
      continue
    }
    pending.set(id, v)
  }
  return pending
}

async function takeCode(repo, code) {
  const hash = await sha256hex(code)
  const id = 'code:' + hash
  // Atomic single-use: only the request whose DELETE returns the row gets it.
  try {
    const row = await repo.db.prepare("DELETE FROM documents WHERE scope='oauth' AND id=? RETURNING body").bind(id).first()
    if (!row?.body) return null
    const value = JSON.parse(row.body)
    return value && typeof value === 'object' ? value : null
  } catch {
    // D1 builds without RETURNING: conditional check then delete.
    const cur = await repo.read('oauth', id)
    if (!cur) return null
    await repo.deleteDocument('oauth', id)
    return cur
  }
}

async function ownerOfToken(store, uid) {
  return (store.db.users || []).find(u => u.id === uid) || null
}

async function issueRefresh(row, now) {
  const value = REFRESH_PREFIX + randomToken(32)
  row.connector = { ...(row.connector || {}), rh: rsha(value), rotated: now }
  row.aexp = Math.min(now + oauth.ACCESS_TTL_MS, row.exp || Infinity)
  return value
}

function connectorFor(entry) {
  return { assistant: entry.assistant, client: entry.clientId, name: entry.clientName }
}

async function handleApprove(repo, request, cfg) {
  const store = await AuthStore.open(repo, request, cfg)
  const user = store.need()
  const body = await readBody(request)
  const id = text(body.id)
  const req = id ? await repo.read('oauth', 'req:' + id) : null
  if (!req || Date.now() - (req.at || 0) > oauth.REQUEST_TTL_MS) {
    return json({ error: 'this sign-in has expired; start it again from the assistant', code: 'expired' }, 400)
  }
  const scopes = cleanTokenScopes(body.scopes)
  if (grantsNothing(scopes)) return json({ error: 'a token needs at least one thing it may see', code: 'nothing-granted' }, 400)
  const days = body.days == null ? DEFAULT_DAYS : Number(body.days)
  if (!TOKEN_DAYS.includes(days)) return json({ error: 'days must be one of ' + TOKEN_DAYS.join(', '), code: 'bad-days' }, 400)
  const now = Date.now()
  const code = randomToken(32)
  const hash = await sha256hex(code)
  const entry = {
    clientId: req.clientId, clientName: req.clientName, redirect: req.redirect, challenge: req.challenge,
    scopes, days, userId: user.id, sv: user.sv || 0, assistant: req.assistant || 'other',
    refresh: !!req.refresh, at: now
  }
  // Consume the consent request and park the one-time code together, then reply with the redirect.
  const del = await repo.db.prepare("DELETE FROM documents WHERE scope='oauth' AND id=? RETURNING body").bind('req:' + id).first()
  if (!del?.body) return json({ error: 'this sign-in has expired; start it again from the assistant', code: 'expired' }, 400)
  await repo.putDocument('oauth', 'code:' + hash, JSON.stringify(entry))
  await audit(repo, cfg, request, 'auth.oauth.approve', { user, msg: req.clientName || 'MCP client' })
  return json({ redirect: withQuery(req.redirect, { code, state: req.state || undefined, iss: cfg.origin }) })
}

async function handleToken(repo, request, cfg) {
  const form = await readFormOrJson(request)
  if (!form.get('client_id')) {
    const id = oauth.basicClientId(request.headers.get('authorization'))
    if (id) form.set('client_id', id)
  }
  const grant = form.get('grant_type')
  if (grant === 'refresh_token') {
    const store = await AuthStore.open(repo, request, cfg)
    let r
    try { r = oauth.refresh(store.db, form, uid => store.db.users.find(u => u.id === uid) || null) }
    catch (e) { if (e instanceof ScopeError) return oauthJson(e.status, { error: 'invalid_grant', error_description: e.message }); throw e }
    if (r.changed) await store.save()
    return oauthJson(r.status, r.body)
  }
  if (grant !== 'authorization_code') {
    return oauthJson(400, { error: 'unsupported_grant_type', error_description: 'only authorization_code and refresh_token' })
  }
  const code = form.get('code') || ''
  if (!code || typeof code !== 'string') return oauthJson(400, { error: 'invalid_grant', error_description: 'the code is unknown, used or expired' })
  const entry = await takeCode(repo, code)
  const bad = desc => oauthJson(400, { error: 'invalid_grant', error_description: desc })
  if (!entry) return bad('the code is unknown, used or expired')
  if (Date.now() - (entry.at || 0) > oauth.CODE_TTL_MS) return bad('the code is unknown, used or expired')
  if (form.get('client_id') && form.get('client_id') !== entry.clientId) return bad('the code was issued to another client')
  if (form.get('redirect_uri') && form.get('redirect_uri') !== entry.redirect) return bad('redirect_uri does not match')
  const verifier = form.get('code_verifier') || ''
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !safeEqual(b64sha(verifier), entry.challenge)) {
    return bad('code_verifier does not match the challenge')
  }
  const store = await AuthStore.open(repo, request, cfg)
  const user = (store.db.users || []).find(u => u.id === entry.userId && !u.disabled)
  if (!user || (user.sv || 0) !== (entry.sv || 0)) return bad('the profile is no longer signed in; connect the assistant again')
  let made
  try {
    made = createToken(store.db, user, {
      name: `${entry.clientName || 'MCP client'} (connector)`, scopes: entry.scopes, days: entry.days,
      evict: row => !!row.connector
    })
  } catch (e) {
    if (e instanceof ScopeError) return oauthJson(e.status, { error: 'invalid_grant', error_description: e.message })
    throw e
  }
  const row = made.row
  row.connector = connectorFor(entry)
  let refreshToken = null, expiresIn = row.exp ? Math.round((row.exp - Date.now()) / 1000) : null
  if (entry.refresh) {
    refreshToken = await issueRefresh(row, Date.now())
    expiresIn = Math.round((row.aexp - Date.now()) / 1000)
  }
  await store.save()
  try {
    const clients = await loadClients(repo)
    const client = clients.oauthClients.find(c => c.id === entry.clientId)
    if (client) { client.used = Date.now(); await saveClients(repo, clients) }
  } catch { /* client usage timestamp is best-effort */ }
  await audit(repo, cfg, request, 'auth.token.create', { user, msg: row.name })
  return oauthJson(200, {
    access_token: made.token, token_type: 'Bearer', scope: oauth.scopeString(row.scopes),
    ...(expiresIn ? { expires_in: expiresIn } : {}), ...(refreshToken ? { refresh_token: refreshToken } : {})
  })
}

async function handleRevoke(repo, request, cfg) {
  const form = await readFormOrJson(request)
  const store = await AuthStore.open(repo, request, cfg)
  const owner = uid => store.db.users.find(u => u.id === uid) || null
  const row = oauth.revocable(store.db, form.get('token') || '', v => findToken(store.db, v, owner))
  if (row) {
    const gone = revokeTokens(store.db, row.userId, row.id)
    if (gone.length) {
      await store.save()
      await audit(repo, cfg, request, 'auth.token.revoke', { uid: row.userId, msg: 'connector revoked' })
    }
  }
  return new Response(null, { status: 200, headers: { 'Cache-Control': 'no-store' } })
}

const DISCOVERY = new Set([
  '/.well-known/oauth-authorization-server', '/.well-known/openid-configuration',
  '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'
])

/** All OAuth routes (discovery + /api/oauth/*) for the remote MCP endpoint. */
export async function handleOAuth(repo, request, env, cfg, url) {
  if (!(cfg.apiTokens && cfg.mcp)) return json({ error: 'not found' }, 404)
  const path = url.pathname.replace(/\/+$/, '') || '/'
  const method = request.method
  if (method === 'GET' && DISCOVERY.has(path)) {
    if (path.endsWith('oauth-authorization-server') || path.endsWith('openid-configuration')) {
      return oauthJson(200, oauth.authServerMetadata(cfg.origin))
    }
    return oauthJson(200, oauth.protectedResourceMetadata(cfg.origin))
  }
  const ip = clientIp(request, cfg) || request.headers.get('cf-connecting-ip') || 'local'
  const anonLimit = async () => repo.throttle('oauth-anon:' + ip, 30, 60)
  if (method === 'POST' && path === '/api/oauth/register') {
    await anonLimit()
    const body = await readBody(request).catch(() => ({}))
    const db = await loadClients(repo)
    const r = oauth.registerClient(db, body)
    if (r.status === 201) await saveClients(repo, db)
    return oauthJson(r.status, r.body)
  }
  if (method === 'GET' && path === '/api/oauth/authorize') {
    await anonLimit()
    const q = url.searchParams
    const opts = { issuer: cfg.origin, resource: cfg.origin + '/mcp' }
    if (oauth.isCimdId(q.get('client_id'))) {
      const c = await oauth.resolveCimd(q.get('client_id'), { fetchDoc: fetchCimd })
      if (!c.ok) return errorText(400, 'openGym could not start this sign-in: ' + c.error)
      opts.client = c.client
    }
    const db = await loadClients(repo)
    const pending = await loadPending(repo)
    const r = oauth.startAuthorize(db, q, pending, Date.now(), opts)
    if (r.ok) {
      await repo.putDocument('oauth', 'req:' + r.request.id, JSON.stringify(r.request))
      return redirect(`${cfg.origin}/#/connect/${r.request.id}`)
    }
    if (r.redirect) return redirect(r.redirect)
    return errorText(400, 'openGym could not start this sign-in: ' + r.error)
  }
  if (method === 'GET' && path === '/api/oauth/request') {
    const store = await AuthStore.open(repo, request, cfg)
    if (!store.user) return json({ error: 'not signed in' }, 401)
    const id = url.searchParams.get('id') || ''
    const req = id ? await repo.read('oauth', 'req:' + id) : null
    const pending = new Map(req ? [[id, req]] : [])
    const d = oauth.describeRequest(pending, id)
    if (!d) return json({ error: 'this sign-in has expired; start it again from the assistant', code: 'expired' }, 404)
    return json(d)
  }
  if (method === 'POST' && path === '/api/oauth/approve') return handleApprove(repo, request, cfg)
  if (method === 'POST' && path === '/api/oauth/deny') {
    const store = await AuthStore.open(repo, request, cfg)
    if (!store.user) return json({ error: 'not signed in' }, 401)
    const body = await readBody(request)
    const id = text(body.id)
    const req = id ? await repo.read('oauth', 'req:' + id) : null
    if (!req) return json({ error: 'this sign-in has expired', code: 'expired' }, 400)
    await repo.deleteDocument('oauth', 'req:' + id).catch(() => {})
    return json({ redirect: withQuery(req.redirect, { error: 'access_denied', state: req.state || undefined, iss: cfg.origin }) })
  }
  if (method === 'POST' && path === '/api/oauth/token') return handleToken(repo, request, cfg)
  if (method === 'POST' && path === '/api/oauth/revoke') return handleRevoke(repo, request, cfg)
  void env
  return json({ error: 'not found' }, 404)
}

/** Hourly cleanup of expired pending requests and codes. */
export async function cleanupOAuth(repo, now = Date.now()) {
  const { results } = await repo.db.prepare("SELECT id,body FROM documents WHERE scope='oauth' AND (id LIKE 'req:%' OR id LIKE 'code:%')").all()
  for (const row of results) {
    let v
    try { v = JSON.parse(row.body) } catch { v = null }
    const ttl = row.id.startsWith('req:') ? oauth.REQUEST_TTL_MS : oauth.CODE_TTL_MS
    if (!v || now - (v.at || 0) > ttl) await repo.deleteDocument('oauth', row.id).catch(() => {})
  }
}
