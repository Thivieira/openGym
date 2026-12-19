#!/usr/bin/env node
// Migrates a Docker ./data directory into SQL for the D1 schema plus an R2 upload manifest.
// Usage:
//   node scripts/migrate-data.mjs --data ./data --out migration.sql --r2-manifest r2.json
// The SQL preserves upstream user/credential/invite/state records. Media bytes stay local and
// are listed in the manifest for wrangler r2 object put (private bucket; no public URLs).
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'

const args = process.argv.slice(2)
const arg = name => {
  const i = args.indexOf(name)
  return i >= 0 ? args[i + 1] : null
}
const dataDir = arg('--data')
if (!dataDir) {
  console.error('usage: node scripts/migrate-data.mjs --data <DATA_DIR> [--out <file.sql>] [--r2-manifest <file.json>] [--drop-unsupported-passwords]')
  process.exit(2)
}
const outFile = arg('--out')
const r2Manifest = arg('--r2-manifest') || (outFile ? outFile + '.r2.json' : null)
const dropScrypt = args.includes('--drop-unsupported-passwords')

const MIME_BY_EXT = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif',
  mp4: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm', wav: 'audio/wav'
}
const sqlStr = s => "'" + String(s).replace(/\u0000/g, '').replace(/'/g, "''") + "'"
const stmt = text => text.endsWith(';') ? text : text + ';'
const byteLength = s => Buffer.byteLength(s, 'utf8')
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex')
const CHUNK = 16 * 1024
function chunks(text) {
  const out = []
  let i = 0
  while (i < text.length) {
    let end = Math.min(text.length, i + CHUNK)
    if (end < text.length) {
      const code = text.charCodeAt(end - 1)
      if (code >= 0xd800 && code <= 0xdbff) end--
    }
    if (end <= i) end = Math.min(text.length, i + 1)
    out.push(text.slice(i, end))
    i = end
  }
  return out
}

const lines = []
const chunksOut = []
const mediaManifest = []
const warnings = []

function addDoc(scope, id, body, updated = Date.now()) {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  chunksOut.push(stmt(`INSERT INTO documents(scope,id,body,updated) VALUES(${sqlStr(scope)},${sqlStr(id)},${sqlStr(text)},${Number(updated) || 0}) ON CONFLICT(scope,id) DO UPDATE SET body=excluded.body,updated=excluded.updated`))
}

let db = { users: [], creds: [], invites: [], subs: [], deviceLinks: [], apiTokens: [] }
const dbFile = path.join(dataDir, 'db.json')
if (fs.existsSync(dbFile)) {
  try { db = JSON.parse(fs.readFileSync(dbFile, 'utf8')) } catch (e) { throw new Error('cannot parse db.json: ' + e.message) }
} else {
  warnings.push('db.json missing; only states/uploads were migrated')
}
let scryptCount = 0
for (const u of db.users || []) {
  if (u.pw && typeof u.pw.h === 'string' && u.pw.h.startsWith('$scrypt$')) {
    scryptCount++
    if (dropScrypt) {
      delete u.pw
      delete u.pwReset
    }
  }
  addDoc('auth', 'user:' + u.id, u)
}
for (const c of db.creds || []) addDoc('auth', 'credential:' + c.id, c)
for (const i of db.invites || []) addDoc('auth', 'invite:' + i.code, i)
for (const l of db.deviceLinks || []) if (l && l.h) addDoc('auth', 'link:' + l.h, l)
for (const t of db.apiTokens || []) if (t && t.id) addDoc('auth', 'token:' + t.id, t)
for (const s of db.subs || []) {
  if (s && typeof s.endpoint === 'string') addDoc('auth', 'sub:' + sha256(s.endpoint), s)
}
for (const c of db.oauthClients || []) if (c && c.id) addDoc('auth', 'oauthClient:' + c.id, c)
if (db.subs?.length) warnings.push(`${db.subs.length} Web Push subscription(s) migrated as preserved rows; push delivery is not implemented on Workers`)
if (scryptCount) warnings.push(`${scryptCount} account(s) have upstream scrypt password hashes; passkeys keep working, but password sign-in must be re-set (or use --drop-unsupported-passwords)`)

let stateCount = 0
for (const f of fs.readdirSync(dataDir)) {
  const m = /^state-([a-zA-Z0-9_-]+)\.json$/.exec(f)
  if (!m) continue
  const uid = m[1]
  const raw = fs.readFileSync(path.join(dataDir, f), 'utf8').trim()
  let parsed
  try { parsed = JSON.parse(raw) } catch { warnings.push('skipped unreadable state file ' + f); continue }
  const rev = Number(parsed._rev) || 0
  const wid = typeof parsed._wid === 'string' ? parsed._wid : null
  chunksOut.push(stmt(`INSERT INTO states(uid,rev,wid,size,updated) VALUES(${sqlStr(uid)},${rev},${wid == null ? 'NULL' : sqlStr(wid)},${byteLength(raw)},${Date.now()}) ON CONFLICT(uid) DO UPDATE SET rev=excluded.rev,wid=excluded.wid,size=excluded.size,updated=excluded.updated`))
  chunksOut.push(stmt(`DELETE FROM state_chunks WHERE uid=${sqlStr(uid)}`))
  chunks(raw).forEach((chunk, idx) => {
    chunksOut.push(stmt(`INSERT INTO state_chunks(uid,idx,body) VALUES(${sqlStr(uid)},${idx},${sqlStr(chunk)})`))
  })
  stateCount++
}

let mediaCount = 0
const uploads = path.join(dataDir, 'uploads')
if (fs.existsSync(uploads)) {
  for (const owner of fs.readdirSync(uploads)) {
    const ownerDir = path.join(uploads, owner)
    if (!fs.statSync(ownerDir).isDirectory()) continue
    for (const file of fs.readdirSync(ownerDir)) {
      const m = /^([0-9a-f]{64})\.(jpg|jpeg|png|webp|gif|mp4|mov|webm|wav)$/.exec(file)
      if (!m) continue
      const hash = m[1]
      const ext = m[2] === 'jpeg' ? 'jpg' : m[2]
      const mime = MIME_BY_EXT[m[2]] || MIME_BY_EXT[ext]
      const full = path.join(ownerDir, file)
      const st = fs.statSync(full)
      const r2Key = `media/${owner}/${hash}.${ext}`
      chunksOut.push(stmt(`INSERT INTO media(owner,hash,mime,ext,size,r2_key,created) VALUES(${sqlStr(owner)},${sqlStr(hash)},${sqlStr(mime)},${sqlStr(ext)},${st.size},${sqlStr(r2Key)},${Math.round(st.mtimeMs)}) ON CONFLICT(owner,hash) DO UPDATE SET mime=excluded.mime,ext=excluded.ext,size=excluded.size,r2_key=excluded.r2_key,created=excluded.created`))
      chunksOut.push(stmt(`INSERT OR IGNORE INTO media_gc(owner,hash,since) VALUES(${sqlStr(owner)},${sqlStr(hash)},${Date.now()})`))
      mediaManifest.push({ owner, hash, mime, ext, size: st.size, key: r2Key, file: path.resolve(full) })
      mediaCount++
    }
  }
}

const sql = [
  '-- Generated by cloudflare/selfhost/scripts/migrate-data.mjs',
  '-- Apply after migrations/0001_initial.sql. Review before importing into any real instance.',
  ...chunksOut
].join('\n') + '\n'
if (outFile) fs.writeFileSync(outFile, sql)
else process.stdout.write(sql)
if (r2Manifest) fs.writeFileSync(r2Manifest, JSON.stringify(mediaManifest, null, 2) + '\n')
for (const w of warnings) console.error('warning:', w)
console.log(`migrated users=${(db.users || []).length} creds=${(db.creds || []).length} invites=${(db.invites || []).length} states=${stateCount} media=${mediaCount}`)
if (r2Manifest && mediaCount) console.log('R2 manifest: ' + r2Manifest)
