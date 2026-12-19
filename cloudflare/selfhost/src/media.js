// Private media storage on R2 plus D1 metadata and the upstream /api/media/* contract.
// Magic-byte sniffing, MP4 box walk and reference-hash rules follow upstream api/media.js;
// R2/private-storage and quota patterns follow linyuchao123/OpenGym cloudflare/ (AGPL-3.0-or-later).
import { HttpError, json, text, readBody, sha256hex } from './http.js'
import { MB_BYTES } from './config.js'

export const HASH_RE = /^[0-9a-f]{64}$/
const HEAD_BYTES = 64
const MB = 1024 * 1024
const DAY = 86400000
const round1 = n => Math.round(n * 10) / 10

export const MEDIA_TYPES = {
  'image/jpeg': { kind: 'image', category: 'still', ext: 'jpg' },
  'image/png': { kind: 'image', category: 'still', ext: 'png' },
  'image/webp': { kind: 'image', category: 'still', ext: 'webp' },
  'image/gif': { kind: 'gif', category: 'still', ext: 'gif' },
  'video/mp4': { kind: 'video', category: 'video', ext: 'mp4' },
  'video/quicktime': { kind: 'video', category: 'video', ext: 'mov' },
  'video/webm': { kind: 'video', category: 'video', ext: 'webm' },
  'audio/wav': { kind: 'audio', category: 'audio', ext: 'wav' }
}
const EXT_MIME = Object.fromEntries(Object.entries(MEDIA_TYPES).map(([mime, t]) => [t.ext, mime]))
const MP4_BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'mp41', 'mp42', 'avc1', 'M4V ', 'M4VP',
  'dash', 'mmp4', 'MSNV', '3gp4', '3gp5', '3gp6', '3g2a'
])
const MESSAGES = {
  'bad-request': 'bad request',
  'media-type': 'that file type is not accepted',
  'media-too-large': 'that file is too large',
  'media-quota': 'your space for photos and videos is full',
  'media-invalid': 'that video could not be read',
  'media-too-long': 'that video is too long',
  'media-missing': 'no such file',
  'hash-mismatch': 'the file does not match its name',
  'storage-full': 'the server is running out of disk space',
  busy: 'too many uploads at once, try again in a moment',
  locked: 'too many uploads, try again later',
  timeout: 'the upload stalled'
}
const mediaError = (status, code, extra, headers) => new HttpError(status, MESSAGES[code] || code, code, extra, headers)

const at = (b, off, ...bytes) => bytes.every((x, i) => b[off + i] === x)
const ascii = (b, off, len) => {
  if (b.length < off + len) return ''
  let s = ''
  for (let i = off; i < off + len; i++) s += String.fromCharCode(b[i])
  return s
}
function vint(b, i, keepMarker) {
  if (i >= b.length || b[i] === 0) return null
  const first = b[i]
  let len = 1
  while (!(first & (0x80 >> (len - 1)))) len++
  if (i + len > b.length) return null
  let v = keepMarker ? first : first & (0xff >> len)
  for (let k = 1; k < len; k++) v = v * 256 + b[i + k]
  return { value: v, len }
}
function ebmlDocType(b) {
  const hs = vint(b, 4, false)
  if (!hs) return null
  let i = 4 + hs.len
  const end = Math.min(b.length, i + hs.value)
  while (i < end) {
    const id = vint(b, i, true)
    const sz = id && vint(b, i + id.len, false)
    if (!sz) return null
    const body = i + id.len + sz.len
    if (id.value === 0x4282) {
      if (body + sz.value > b.length) return null
      return ascii(b, body, sz.value).replace(/\0+$/, '')
    }
    i = body + sz.value
  }
  return null
}

export function sniffMedia(head) {
  const b = head instanceof Uint8Array ? head : new Uint8Array(head || [])
  const as = mime => ({ mime, ...MEDIA_TYPES[mime] })
  if (at(b, 0, 0xff, 0xd8, 0xff)) return as('image/jpeg')
  if (at(b, 0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return as('image/png')
  if (ascii(b, 0, 6) === 'GIF87a' || ascii(b, 0, 6) === 'GIF89a') return as('image/gif')
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return as('image/webp')
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WAVE') {
    const format = b.length >= 22 ? b[20] | (b[21] << 8) : 0
    return ascii(b, 12, 4) === 'fmt ' && format === 1 ? as('audio/wav') : null
  }
  if (ascii(b, 4, 4) === 'ftyp') {
    const brand = ascii(b, 8, 4)
    if (brand === 'qt  ') return as('video/quicktime')
    if (MP4_BRANDS.has(brand)) return as('video/mp4')
    return null
  }
  if (at(b, 0, 0x1a, 0x45, 0xdf, 0xa3)) return ebmlDocType(b) === 'webm' ? as('video/webm') : null
  return null
}

const u32 = (b, o) => ((b[o] * 0x1000000) + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3]) >>> 0
const u64 = (b, o) => {
  let n = 0
  for (let i = 0; i < 8; i++) n = n * 256 + b[o + i]
  return n > Number.MAX_SAFE_INTEGER ? Number.MAX_SAFE_INTEGER : n
}
function boxAt(b, pos, end) {
  if (end - pos < 8) return null
  let size = u32(b, pos)
  let headerLen = 8
  if (size === 1) {
    if (end - pos < 16) return null
    size = u64(b, pos + 8)
    if (size === Number.MAX_SAFE_INTEGER) return null
    headerLen = 16
  } else if (size === 0) size = end - pos
  if (size < headerLen || pos + size > end) return null
  return { type: ascii(b, pos + 4, 4), body: pos + headerLen, bodyLen: size - headerLen, end: pos + size }
}
function mp4Info(b) {
  try {
    let pos = 0, count = 0, brand = null, moov = null
    while (pos < b.length) {
      if (++count > 10000) return null
      const box = boxAt(b, pos, b.length)
      if (!box) return null
      if (count === 1) {
        if (box.type !== 'ftyp' || box.bodyLen < 4) return null
        brand = ascii(b, box.body, 4)
      }
      if (box.type === 'moov') { moov = box; break }
      pos = box.end
    }
    if (!moov) return null
    let timescale = 0, dur = null, fragDur = null, sawMvhd = false
    pos = moov.body
    while (pos < moov.end) {
      if (++count > 10000) return null
      const box = boxAt(b, pos, moov.end)
      if (!box) return null
      if (box.type === 'mvhd' && !sawMvhd) {
        sawMvhd = true
        const len = Math.min(box.bodyLen, 32)
        const v = b.subarray(box.body, box.body + len)
        if (v.length < 20) return null
        if (v[0] === 1) {
          if (v.length < 32) return null
          timescale = u32(v, 20)
          dur = u64(v, 24)
        } else {
          timescale = u32(v, 12)
          dur = u32(v, 16)
        }
      } else if (box.type === 'mvex') {
        let p = box.body
        while (p < box.end) {
          if (++count > 10000) return null
          const c = boxAt(b, p, box.end)
          if (!c) return null
          if (c.type === 'mehd') {
            const len = Math.min(c.bodyLen, 12)
            const v = b.subarray(c.body, c.body + len)
            if (v.length >= 8) {
              const wide = v[0] === 1 && v.length >= 12
              const d = wide ? u64(v, 4) : u32(v, 4)
              if (d !== 0 && d !== (wide ? Number.MAX_SAFE_INTEGER : 0xffffffff)) fragDur = d
            }
          }
          p = c.end
        }
      }
      pos = box.end
    }
    if (!sawMvhd || !timescale) return null
    const ticks = dur ?? fragDur
    return { brand, durationSec: ticks == null ? null : Math.round((ticks / timescale) * 1000) / 1000 }
  } catch { return null }
}

export function referencedHashes(state) {
  const out = new Set()
  if (!state || typeof state !== 'object') return out
  const isObj = v => !!v && typeof v === 'object' && !Array.isArray(v)
  const add = r => { if (r && typeof r === 'object' && typeof r.hash === 'string' && HASH_RE.test(r.hash)) out.add(r.hash) }
  const ref = m => { add(m); add(m.poster) }
  for (const c of Array.isArray(state.customEx) ? state.customEx : []) if (isObj(c) && isObj(c.media)) ref(c.media)
  for (const w of Array.isArray(state.workouts) ? state.workouts : []) {
    if (!isObj(w) || !Array.isArray(w.media)) continue
    for (const m of w.media) if (isObj(m)) ref(m)
  }
  for (const w of Array.isArray(state.workouts) ? state.workouts : []) {
    if (!isObj(w) || !Array.isArray(w.entries)) continue
    for (const e of w.entries) {
      if (!isObj(e) || !Array.isArray(e.sets)) continue
      for (const st of e.sets) if (isObj(st) && Array.isArray(st.media)) for (const m of st.media) if (isObj(m)) ref(m)
    }
  }
  if (isObj(state.dayPhotos)) for (const e of Object.values(state.dayPhotos)) if (isObj(e) && isObj(e.m)) ref(e.m)
  for (const e of Array.isArray(state.sounds) ? state.sounds : []) if (isObj(e) && isObj(e.m)) ref(e.m)
  if (isObj(state.exMedia)) for (const e of Object.values(state.exMedia)) if (isObj(e) && isObj(e.m)) ref(e.m)
  if (isObj(state.avatar) && isObj(state.avatar.m)) ref(state.avatar.m)
  return out
}

const capMB = (limits, kind) => kind === 'video' ? limits.videoMB : kind === 'gif' ? limits.gifMB : kind === 'audio' ? limits.audioMB : limits.imageMB
const capOf = (limits, kind) => capMB(limits, kind) * MB

async function readCapped(request, max, maxMB) {
  const len = request.headers.get('content-length')
  if (len != null && Number(len) > max) throw mediaError(413, 'media-too-large', { maxMB })
  if (!request.body) return new Uint8Array()
  const reader = request.body.getReader()
  const parts = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > max) {
      try { await reader.cancel() } catch {}
      throw mediaError(413, 'media-too-large', { maxMB })
    }
    parts.push(value)
  }
  const out = new Uint8Array(size)
  let atPos = 0
  for (const p of parts) { out.set(p, atPos); atPos += p.byteLength }
  return out
}

async function usageOf(repo, uid, limits) {
  const row = await repo.db.prepare(
    'SELECT COALESCE(SUM(size),0) AS bytes, COUNT(*) AS count FROM media WHERE owner=?'
  ).bind(uid).first()
  return { bytes: Number(row?.bytes) || 0, count: Number(row?.count) || 0, quotaBytes: limits.quotaMB * MB }
}

const wrongAccount = (request, user) => {
  const want = request.headers.get('x-opengym-account')
  return typeof want === 'string' && want !== '' && want !== String(user.id)
}
const ACCOUNT_MISMATCH = { error: 'signed in as another account now', code: 'account-mismatch' }

async function sweepUser(repo, bucket, uid, state, limits, { graceMs } = {}) {
  const out = { removed: 0, freedBytes: 0, skipped: false }
  const { results } = await repo.db.prepare('SELECT hash,size,r2_key FROM media WHERE owner=?').bind(uid).all()
  if (!results.length) return out
  if (!state) { out.skipped = true; return out }
  const refs = referencedHashes(state)
  const apply = graceMs == null ? limits.gcGraceDays * DAY : graceMs
  const now = Date.now()
  const { results: marks } = await repo.db.prepare('SELECT hash,since FROM media_gc WHERE owner=?').bind(uid).all()
  const markMap = new Map(marks.map(m => [m.hash, m.since]))
  const removedRows = []
  for (const row of results) {
    if (refs.has(row.hash)) {
      if (markMap.has(row.hash)) await repo.db.prepare('DELETE FROM media_gc WHERE owner=? AND hash=?').bind(uid, row.hash).run()
      continue
    }
    if (apply > 0) {
      const since = markMap.get(row.hash)
      if (since == null) {
        await repo.db.prepare('INSERT OR IGNORE INTO media_gc(owner,hash,since) VALUES(?,?,?)').bind(uid, row.hash, now).run()
        continue
      }
      if (now - since < apply) continue
    }
    try { await bucket.delete(row.r2_key) } catch { continue }
    removedRows.push(row.hash)
    out.removed++
    out.freedBytes += Number(row.size) || 0
  }
  for (let i = 0; i < removedRows.length; i += 50) {
    const chunk = removedRows.slice(i, i + 50)
    const stmts = [
      repo.db.prepare('DELETE FROM media WHERE owner=? AND hash IN (' + chunk.map(() => '?').join(',') + ')').bind(uid, ...chunk),
      repo.db.prepare('DELETE FROM media_gc WHERE owner=? AND hash IN (' + chunk.map(() => '?').join(',') + ')').bind(uid, ...chunk)
    ]
    await repo.db.batch(stmts)
  }
  return out
}

export async function deleteUserMedia(repo, bucket, uid) {
  const { results } = await repo.db.prepare('SELECT hash,r2_key FROM media WHERE owner=?').bind(uid).all()
  for (const row of results) {
    try { await bucket?.delete(row.r2_key) } catch { /* best-effort during account removal */ }
  }
  await repo.db.batch([
    repo.db.prepare('DELETE FROM media WHERE owner=?').bind(uid),
    repo.db.prepare('DELETE FROM media_gc WHERE owner=?').bind(uid)
  ])
}

export async function handleMedia(repo, request, cfg, env, key, url, user) {
  const limits = cfg.media
  const bucket = env.MEDIA
  if (!limits.enabled || !bucket) throw new HttpError(404, 'not found')
  if (!user) return json({ error: 'not signed in' }, 401)

  if (key === 'PUT /api/media/{hash}') {
    if (wrongAccount(request, user)) return json(ACCOUNT_MISMATCH, 409)
    const hash = url.pathname.slice('/api/media/'.length)
    if (!HASH_RE.test(hash)) throw mediaError(400, 'bad-request')
    await repo.throttle('media-upload:' + user.id, limits.uploadsPerHour, 3600)
    const declaredMime = String(request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase()
    const declared = MEDIA_TYPES[declaredMime]
    if (!declared) {
      try { await request.body?.cancel() } catch {}
      throw mediaError(415, 'media-type')
    }
    const cap = capOf(limits, declared.kind)
    const maxMB = capMB(limits, declared.kind)
    const declaredLen = request.headers.get('content-length')
    if (declaredLen != null && Number(declaredLen) > cap) {
      try { await request.body?.cancel() } catch {}
      throw mediaError(413, 'media-too-large', { maxMB })
    }
    const existing = await repo.db.prepare('SELECT mime,ext,size,r2_key FROM media WHERE owner=? AND hash=?').bind(user.id, hash).first()
    if (existing && (declaredLen == null || Number(declaredLen) === existing.size)) {
      try { await request.body?.cancel() } catch {}
      return json({ ok: true, hash, mime: existing.mime, size: existing.size, existed: true }, 200)
    }
    const bytes = await readCapped(request, cap, maxMB)
    if (bytes.byteLength === 0) throw mediaError(400, 'bad-request')
    if (await sha256hex(bytes) !== hash) throw mediaError(400, 'hash-mismatch')
    const sn = sniffMedia(bytes.subarray(0, Math.min(bytes.length, 64 * 1024)))
    if (!sn || sn.category !== declared.category) throw mediaError(415, 'media-type')
    if (bytes.byteLength > capOf(limits, sn.kind)) throw mediaError(413, 'media-too-large', { maxMB: capMB(limits, sn.kind) })
    if (sn.ext === 'mp4' || sn.ext === 'mov') {
      const info = mp4Info(bytes)
      if (!info) throw mediaError(415, 'media-invalid')
      if (info.durationSec != null && info.durationSec > limits.videoSec + 1) throw mediaError(413, 'media-too-long', { maxSec: limits.videoSec })
    }
    const usage = await usageOf(repo, user.id, limits)
    const quotaBytes = limits.quotaMB * MB
    if (quotaBytes && usage.bytes + bytes.byteLength > quotaBytes) {
      throw mediaError(413, 'media-quota', { usedMB: round1(usage.bytes / MB), quotaMB: limits.quotaMB })
    }
    const r2Key = `media/${user.id}/${hash}.${sn.ext}`
    const insert = await repo.db.prepare(
      `INSERT INTO media(owner,hash,mime,ext,size,r2_key,created)
       SELECT ?,?,?,?,?,?,?
       WHERE ? = 0 OR (SELECT COALESCE(SUM(size),0) FROM media WHERE owner=?) + ? <= ?
       ON CONFLICT(owner,hash) DO UPDATE SET mime=excluded.mime,ext=excluded.ext,size=excluded.size,r2_key=excluded.r2_key,created=excluded.created`
    ).bind(user.id, hash, sn.mime, sn.ext, bytes.byteLength, r2Key, Date.now(),
      quotaBytes, user.id, bytes.byteLength, quotaBytes).run()
    if (!insert.meta?.changes) {
      const raced = await repo.db.prepare('SELECT mime,size FROM media WHERE owner=? AND hash=?').bind(user.id, hash).first()
      if (raced && raced.size === bytes.byteLength) return json({ ok: true, hash, mime: raced.mime, size: raced.size, existed: true }, 200)
      throw mediaError(413, 'media-quota', { usedMB: round1(usage.bytes / MB), quotaMB: limits.quotaMB })
    }
    try {
      await bucket.put(r2Key, bytes, { httpMetadata: { contentType: sn.mime }, customMetadata: { owner: user.id, hash } })
    } catch (e) {
      try { await repo.db.prepare('DELETE FROM media WHERE owner=? AND hash=?').bind(user.id, hash).run() } catch {}
      throw e
    }
    await repo.db.prepare('INSERT OR IGNORE INTO media_gc(owner,hash,since) VALUES(?,?,?)').bind(user.id, hash, Date.now()).run()
    return json({ ok: true, hash, mime: sn.mime, size: bytes.byteLength, existed: false }, 201)
  }

  if (key === 'GET /api/media/{hash}') {
    const hash = url.pathname.slice('/api/media/'.length)
    if (!HASH_RE.test(hash)) throw mediaError(400, 'bad-request')
    const row = await repo.db.prepare('SELECT mime,ext,size,r2_key FROM media WHERE owner=? AND hash=?').bind(user.id, hash).first()
    if (!row) throw mediaError(404, 'media-missing')
    const object = await bucket.get(row.r2_key)
    if (!object) {
      await repo.db.prepare('DELETE FROM media WHERE owner=? AND hash=?').bind(user.id, hash).run()
      throw mediaError(404, 'media-missing')
    }
    const headers = new Headers({
      'Content-Type': row.mime,
      'Content-Length': String(row.size),
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Content-Disposition': `inline; filename="${hash}.${row.ext}"`,
      'X-Robots-Tag': 'noindex',
      'Access-Control-Expose-Headers': 'Content-Length'
    })
    return new Response(request.method === 'HEAD' ? null : object.body, { status: 200, headers })
  }

  if (key === 'POST /api/media/missing') {
    if (wrongAccount(request, user)) return json(ACCOUNT_MISMATCH, 409)
    const body = await readBody(request)
    const hashes = body.hashes
    if (!Array.isArray(hashes) || hashes.length > 1000 || !hashes.every(h => typeof h === 'string' && HASH_RE.test(h))) {
      return json({ error: 'hashes must be a list of at most 1000 lowercase sha256 hex strings', code: 'bad-request' }, 400)
    }
    const { results } = await repo.db.prepare('SELECT hash FROM media WHERE owner=?').bind(user.id).all()
    const have = new Set(results.map(r => r.hash))
    const missing = [...new Set(hashes)].filter(h => !have.has(h))
    return json({ missing, usage: await usageOf(repo, user.id, limits) })
  }

  if (key === 'POST /api/media/sweep') {
    await readBody(request)
    await repo.throttle('media-sweep:' + user.id, 10, 3600)
    const state = await repo.readState(user.id)
    const r = await sweepUser(repo, bucket, user.id, state, limits, { graceMs: 0 })
    return json({ removed: r.removed, freedBytes: r.freedBytes, usage: await usageOf(repo, user.id, limits) })
  }
  throw new HttpError(404, 'not found')
}

export { sweepUser, EXT_MIME }
