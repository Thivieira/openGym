// Profile sync (revision-checked, stamped) and scoped-token routes.
// State merge/stamp behaviour mirrors upstream api/server.js commitState; D1 chunked atomic
// write draws on linyuchao123/OpenGym cloudflare/ (AGPL-3.0-or-later).
import { stampPut } from '../../../api/sync-stamps.js'
import {
  createToken, findToken, touchToken, listTokens, revokeTokens, scopedState, mergeScoped,
  readCategories, ScopeError, TOKEN_CATEGORIES, TOKEN_DAYS, DEFAULT_DAYS
} from '../../../api/tokens.js'
import { HttpError, json, readBody, text, randomHex, sha256hex } from './http.js'
import { audit } from './audit.js'

export const forClient = s => {
  if (!s || typeof s !== 'object' || !('_unstamped' in s || '_prior' in s)) return s
  const { _unstamped, _prior, ...rest } = s
  return rest
}

const record = x => !!x && typeof x === 'object' && !Array.isArray(x)
const records = v => (Array.isArray(v) ? v.filter(record) : [])
const list = v => v == null || Array.isArray(v)

export function validateStateForPut(body) {
  const state = body.state
  if (!state || typeof state !== 'object') throw new HttpError(400, 'state required')
  if (!Array.isArray(state) && !Object.keys(state).some(k => k !== '_rev' && k !== '_ts')) {
    throw new HttpError(400, 'state required')
  }
  if (Array.isArray(state) || !list(state.workouts) || !list(state.routines)) {
    throw new HttpError(400, 'invalid state')
  }
  for (const k of ['workouts', 'routines']) if (Array.isArray(state[k])) state[k] = records(state[k])
  return state
}

export async function commitState(repo, uid, cur, meta, state, { overRead = false, stamped = false } = {}) {
  const curRev = cur?._rev || meta?.rev || 0
  delete state.active
  const storedReset = Number(cur?.resetAt) || 0
  if (storedReset > (Number(state.resetAt) || 0)) {
    state.resetAt = cur.resetAt
    if (cur.resetIds && typeof cur.resetIds === 'object') state.resetIds = cur.resetIds
    else delete state.resetIds
  }
  const report = {}
  try { stampPut(cur, state, { overRead, stamped, report }) }
  catch (e) { if (e instanceof RangeError) return { status: 400, body: { error: 'invalid state' } }; throw e }
  state._rev = curRev + (report.changed ? 2 : 1)
  state._wids = [...(Array.isArray(cur?._wids) ? cur._wids : []), ...(cur?._wid ? [cur._wid] : [])]
    .filter(x => typeof x === 'string').slice(-50)
  state._wid = randomHex(8)
  let textState
  try { textState = JSON.stringify(state) }
  catch (e) { if (e instanceof RangeError) return { status: 400, body: { error: 'invalid state' } }; throw e }
  void textState
  try {
    await repo.writeStateAtomic(uid, {
      exists: !!meta,
      rev: meta?.rev || 0,
      wid: meta?.wid || null
    }, state)
  } catch (e) {
    if (e?.conflict || e?.status === 409) {
      const latest = await repo.readStateWithMeta(uid)
      return {
        status: 409,
        body: { error: 'conflict', rev: latest.rev || latest.state?._rev || 0, state: forClient(latest.state), ...(latest.wid ? { wid: latest.wid } : {}) }
      }
    }
    throw e
  }
  return { status: 200, body: { ok: true, ts: state._ts || null, rev: curRev + 1, wid: state._wid } }
}

export async function putData(repo, user, body) {
  const state = validateStateForPut(body)
  const { state: cur, meta, rev: metaRev } = await repo.readStateWithMeta(user.id)
  const curRev = cur?._rev ?? metaRev ?? 0
  const curWid = cur?._wid || meta?.wid || null
  if ((body.baseRev != null && body.baseRev !== curRev) ||
      (body.baseRev != null && typeof body.baseWid === 'string' && cur?._wid && body.baseWid !== cur._wid)) {
    return { status: 409, body: { error: 'conflict', rev: curRev, state: forClient(cur) } }
  }
  return commitState(repo, user.id, cur, meta, state, {
    overRead: body.baseRev != null && body.baseRev === curRev,
    stamped: body.stamped === true
  })
}

export async function loadTokenDb(repo) {
  const { results } = await repo.db.prepare(
    "SELECT id,body FROM documents WHERE scope='auth' AND (id LIKE 'user:%' OR id LIKE 'token:%')"
  ).all()
  const db = { users: [], apiTokens: [] }
  for (const row of results) {
    let v
    try { v = JSON.parse(row.body) } catch { continue }
    if (row.id.startsWith('user:')) db.users.push(v)
    else if (row.id.startsWith('token:')) db.apiTokens.push(v)
  }
  return db
}

export async function tokenAuth(repo, request) {
  const auth = request.headers.get('authorization') || ''
  const raw = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
  const db = await loadTokenDb(repo)
  const ownerOf = uid => db.users.find(u => u.id === uid) || null
  const row = findToken(db, raw, ownerOf)
  if (!row) throw new HttpError(401, 'not signed in')
  const user = ownerOf(row.userId)
  if (touchToken(row)) {
    try { await repo.putDocument('auth', 'token:' + row.id, JSON.stringify(row)) } catch { /* usage timestamp is best-effort */ }
  }
  return { row, user, db, token: raw }
}

// Each repository read parses a fresh document. Keep the Worker and HTTP projections identical.
export async function readTokenData(repo, a) {
  const { state, meta } = await repo.readStateWithMeta(a.user.id)
  const rev = state?._rev ?? meta?.rev ?? 0
  const wid = state?._wid || meta?.wid || null
  return { state: state ? scopedState(state, a.row.scopes) : null, rev, ...(wid ? { wid } : {}) }
}

export async function tokenApiRoute(repo, request, cfg, key, url) {
  const a = await tokenAuth(repo, request)
  if (key === 'GET /api/token/me') {
    return json({ user: { id: a.user.id, name: a.user.name || '' }, token: { id: a.row.id, name: a.row.name, scopes: { ...a.row.scopes }, exp: a.row.exp || null } })
  }
  if (key === 'GET /api/token/data') {
    return json(await readTokenData(repo, a))
  }
  if (key === 'GET /api/token/data/rev') {
    return json(await repo.readStateRev(a.user.id))
  }
  if (key === 'PUT /api/token/data') {
    const body = await readBody(request)
    if (!body.state || typeof body.state !== 'object' || Array.isArray(body.state)) return json({ error: 'state required' }, 400)
    if (!Number.isInteger(body.baseRev)) return json({ error: 'baseRev required: write over the revision you read', code: 'base-rev' }, 400)
    const { state: cur, meta } = await repo.readStateWithMeta(a.user.id)
    if (!cur) return json({ error: 'this profile has not synced from a device yet', code: 'not-synced' }, 409)
    const curRev = cur._rev ?? meta?.rev ?? 0
    if (body.baseRev !== curRev || (typeof body.baseWid === 'string' && cur._wid && body.baseWid !== cur._wid)) {
      return json({ error: 'conflict', rev: curRev, state: scopedState(cur, a.row.scopes), ...(cur._wid ? { wid: cur._wid } : {}) }, 409)
    }
    let merged
    try { merged = mergeScoped(cur, body.state, a.row.scopes) }
    catch (e) {
      if (e instanceof ScopeError) return json({ error: e.message, code: e.code }, e.status)
      throw e
    }
    if (!merged.touched.length) return json({ ok: true, unchanged: true, rev: curRev, ...(cur._wid ? { wid: cur._wid } : {}) })
    const next = merged.next
    if (!list(next.workouts) || !list(next.routines)) return json({ error: 'invalid state' }, 400)
    for (const k of ['workouts', 'routines']) if (Array.isArray(next[k])) next[k] = records(next[k])
    await repo.throttle('token-write:' + a.row.id, cfg.tokenWritesPerHour, 3600)
    const done = await commitState(repo, a.user.id, cur, meta, next, { overRead: true, stamped: false })
    return json(done.body, done.status)
  }
  throw new HttpError(404, 'not found')
}

export async function sessionTokenRoute(store, key, cfg) {
  const user = store.need()
  if (key === 'GET /api/tokens') {
    return json({ tokens: listTokens(store.db, user), categories: TOKEN_CATEGORIES, days: TOKEN_DAYS, defaultDays: DEFAULT_DAYS, mcp: cfg.mcp })
  }
  if (key === 'POST /api/tokens') {
    const body = await readBody(store.request)
    let made
    try {
      made = createToken(store.db, user, { name: text(body.name), scopes: body.scopes, days: body.days })
    } catch (e) {
      if (e instanceof ScopeError) return json({ error: e.message, code: e.code }, e.status)
      throw e
    }
    await store.save()
    await audit(store.repo, cfg, store.request, 'auth.token.create', { user, msg: made.row.name })
    return json({ token: made.token, tokens: listTokens(store.db, user), id: made.row.id })
  }
  if (key === 'POST /api/tokens/revoke') {
    const body = await readBody(store.request)
    const gone = revokeTokens(store.db, user.id, text(body.id) || null)
    if (gone.length) {
      await store.save()
      await audit(store.repo, cfg, store.request, 'auth.token.revoke', { user, msg: gone.length === 1 ? gone[0].name : `${gone.length} tokens` })
    }
    return json({ ok: true, revoked: gone.length, tokens: listTokens(store.db, user) })
  }
  return null
}
