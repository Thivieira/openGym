import { HttpError } from './http.js'

// D1 document store + atomic chunked state store.
// Revision checks execute in the same D1 batch as the writes (pattern adapted from
// linyuchao123/OpenGym cloudflare/src/repository.js, AGPL-3.0-or-later).
const MAX_AUTH_DOC_BYTES = 1024 * 1024
const MAX_STATE_BYTES = 5 * 1024 * 1024
const CHUNK_CHARS = 128 * 1024
const MAX_CHANGES = 200

const byteLength = s => new TextEncoder().encode(s).byteLength
const isConflict = e => /revision-conflict/i.test(String(e?.message || e || ''))

export class Repository {
  constructor(db) { this.db = db }

  async load(scope) {
    const { results } = await this.db.prepare('SELECT id,body FROM documents WHERE scope=? ORDER BY id').bind(scope).all()
    return { scope, rows: new Map(results.map(r => [r.id, r.body])) }
  }

  async read(scope, id) {
    const row = await this.db.prepare('SELECT body FROM documents WHERE scope=? AND id=?').bind(scope, id).first()
    if (!row) return null
    try { return JSON.parse(row.body) } catch { return null }
  }

  async putDocument(scope, id, body) {
    if (typeof body !== 'string') body = JSON.stringify(body)
    if (byteLength(body) > MAX_AUTH_DOC_BYTES) throw new HttpError(413, 'document too large')
    await this.db.prepare(
      'INSERT INTO documents(scope,id,body,updated) VALUES(?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET body=excluded.body,updated=excluded.updated'
    ).bind(scope, id, body, Date.now()).run()
  }

  async deleteDocument(scope, id) {
    await this.db.prepare('DELETE FROM documents WHERE scope=? AND id=?').bind(scope, id).run()
  }

  async save(snapshot, rows, { maxChanges = MAX_CHANGES, supervised = false } = {}) {
    const changes = []
    const checks = []
    const checked = new Set()
    const check = id => {
      if (checked.has(id)) return
      checked.add(id)
      checks.push(this.db.prepare('INSERT INTO document_checks(scope,id,expected) VALUES(?,?,?)')
        .bind(snapshot.scope, id, snapshot.rows.has(id) ? snapshot.rows.get(id) : null))
    }
    for (const [id, body] of rows) {
      if (snapshot.rows.get(id) === body) continue
      if (byteLength(body) > MAX_AUTH_DOC_BYTES) throw new HttpError(413, 'document too large')
      check(id)
      changes.push(this.db.prepare(
        'INSERT INTO documents(scope,id,body,updated) VALUES(?,?,?,?) ON CONFLICT(scope,id) DO UPDATE SET body=excluded.body,updated=excluded.updated'
      ).bind(snapshot.scope, id, body, Date.now()))
    }
    for (const id of snapshot.rows.keys()) {
      if (rows.has(id)) continue
      check(id)
      changes.push(this.db.prepare('DELETE FROM documents WHERE scope=? AND id=?').bind(snapshot.scope, id))
    }
    if (!changes.length) return
    if (!supervised && changes.length > maxChanges) throw new HttpError(413, 'too many changes in one request')
    const statements = [...checks, ...changes, this.db.prepare('DELETE FROM document_checks WHERE scope=?').bind(snapshot.scope)]
    try { await this.db.batch(statements) }
    catch (e) {
      if (isConflict(e)) throw new HttpError(409, 'conflict', 'conflict')
      throw e
    }
    snapshot.rows = new Map(rows)
    snapshot.rev = (snapshot.rev || 0) + 1
  }

  async throttle(key, limit = 30, seconds = 60) {
    const now = Date.now()
    const expires = now + seconds * 1000
    const row = await this.db.prepare(
      `INSERT INTO rate_limits(key,hits,expires) VALUES(?,1,?)
       ON CONFLICT(key) DO UPDATE SET
         hits = CASE WHEN expires < ? THEN 1 ELSE hits + 1 END,
         expires = CASE WHEN expires < ? THEN excluded.expires ELSE expires END
       RETURNING hits, expires`
    ).bind(key, expires, now, now).first()
    if (row && row.hits > limit) {
      const wait = Math.max(1, Math.ceil((row.expires - now) / 1000))
      throw new HttpError(429, 'too many requests, try again later', 'locked', { retryAfter: wait }, { 'Retry-After': String(wait) })
    }
  }

  async stateMeta(uid) {
    return this.db.prepare('SELECT uid,rev,wid,size,updated FROM states WHERE uid=?').bind(uid).first()
  }

  async readStateWithMeta(uid) {
    const res = await this.db.batch([
      this.db.prepare('SELECT uid,rev,wid,size,updated FROM states WHERE uid=?').bind(uid),
      this.db.prepare('SELECT body FROM state_chunks WHERE uid=? ORDER BY idx').bind(uid)
    ])
    const meta = res[0].results[0] || null
    if (!meta) return { state: null, meta: null, rev: 0, wid: null }
    const text = res[1].results.map(r => r.body).join('')
    let state
    try { state = JSON.parse(text) }
    catch { throw new HttpError(503, 'state unreadable', 'state-unreadable') }
    return { state, meta, rev: meta.rev || 0, wid: meta.wid || null }
  }

  async readState(uid) {
    return (await this.readStateWithMeta(uid)).state
  }

  async readStateRev(uid) {
    const meta = await this.stateMeta(uid)
    return meta ? { rev: meta.rev || 0, ...(meta.wid ? { wid: meta.wid } : {}) } : { rev: 0 }
  }

  async writeStateAtomic(uid, { exists, rev, wid }, state) {
    let text
    try { text = JSON.stringify(state) }
    catch (e) { if (e instanceof RangeError) throw new HttpError(400, 'invalid state'); throw e }
    if (byteLength(text) > MAX_STATE_BYTES) throw new HttpError(413, 'state too large')
    const chunks = []
    let i = 0
    while (i < text.length) {
      let end = Math.min(text.length, i + CHUNK_CHARS)
      // Never split a UTF-16 surrogate pair across D1 rows.
      if (end < text.length) {
        const code = text.charCodeAt(end - 1)
        if (code >= 0xd800 && code <= 0xdbff) end--
      }
      if (end <= i) end = Math.min(text.length, i + 1)
      chunks.push(text.slice(i, end))
      i = end
    }
    const nextRev = Number(state._rev) || 0
    const nextWid = typeof state._wid === 'string' ? state._wid : null
    const statements = [
      this.db.prepare('INSERT INTO state_checks(uid,expected_rev,expected_wid,expected_exists) VALUES(?,?,?,?)')
        .bind(uid, exists ? (rev || 0) : 0, wid || null, exists ? 1 : 0),
      this.db.prepare('DELETE FROM state_chunks WHERE uid=?').bind(uid)
    ]
    for (let n = 0; n < chunks.length; n++) {
      statements.push(this.db.prepare('INSERT INTO state_chunks(uid,idx,body) VALUES(?,?,?)').bind(uid, n, chunks[n]))
    }
    statements.push(
      this.db.prepare('INSERT INTO states(uid,rev,wid,size,updated) VALUES(?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET rev=excluded.rev,wid=excluded.wid,size=excluded.size,updated=excluded.updated')
        .bind(uid, nextRev, nextWid, byteLength(text), Date.now()),
      this.db.prepare('DELETE FROM state_checks WHERE uid=?').bind(uid)
    )
    try { await this.db.batch(statements) }
    catch (e) {
      if (isConflict(e)) throw Object.assign(new HttpError(409, 'conflict', 'conflict'), { conflict: true })
      throw e
    }
  }

  async deleteState(uid) {
    await this.db.batch([
      this.db.prepare('DELETE FROM state_chunks WHERE uid=?').bind(uid),
      this.db.prepare('DELETE FROM states WHERE uid=?').bind(uid)
    ])
  }
}

export async function cleanupExpired(db, now = Date.now()) {
  await db.batch([
    db.prepare(`DELETE FROM documents WHERE scope='auth' AND
      (id LIKE 'session:%' OR id LIKE 'challenge:%' OR id LIKE 'pair:%' OR id LIKE 'link:%')
      AND CAST(json_extract(body,'$.exp') AS INTEGER) < ?`).bind(now),
    db.prepare('DELETE FROM rate_limits WHERE expires < ?').bind(now),
    db.prepare("DELETE FROM documents WHERE scope='audit' AND CAST(json_extract(body,'$.ts') AS INTEGER) < ?")
      .bind(now - 90 * 86400000)
  ])
}
