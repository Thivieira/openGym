// HTTP helpers shared by the Worker runtime. Keeps the upstream JSON/error contract.
export const MAX_BODY = 5 * 1024 * 1024

export class HttpError extends Error {
  constructor(status, message, code, extra, headers) {
    super(message)
    this.status = status
    this.code = code
    this.extra = extra
    this.headers = headers
  }
}

export function json(body, status = 200, headers = {}) {
  const out = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  })
  for (const [k, v] of Object.entries(headers || {})) {
    if (Array.isArray(v)) for (const item of v) out.append(k, item)
    else if (v != null) out.set(k, String(v))
  }
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: out })
}

export const text = v => (typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '')
export const nowIso = () => new Date().toISOString()

export function randomBytes(n) {
  const b = new Uint8Array(n)
  crypto.getRandomValues(b)
  return b
}
export const b64url = bytes => {
  let s = ''
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i])
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
export const b64urlToBytes = s => {
  const bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
export const hexOf = bytes => Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2, '0')).join('')
export const randomToken = (n = 32) => b64url(randomBytes(n))
export const randomHex = (n = 8) => hexOf(randomBytes(n))
export async function sha256hex(input) {
  const data = typeof input === 'string' ? new TextEncoder().encode(input) : input
  return hexOf(await crypto.subtle.digest('SHA-256', data))
}
export function timingSafeEqualBytes(a, b) {
  const x = a instanceof Uint8Array ? a : new Uint8Array(a)
  const y = b instanceof Uint8Array ? b : new Uint8Array(b)
  let diff = x.length ^ y.length
  const n = Math.max(x.length, y.length)
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0)
  return diff === 0
}

async function readAllCapped(stream, max) {
  if (!stream) return new Uint8Array()
  const reader = stream.getReader()
  const parts = []
  let size = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > max) {
      try { await reader.cancel() } catch {}
      throw new HttpError(413, 'body too large')
    }
    parts.push(value)
  }
  const out = new Uint8Array(size)
  let at = 0
  for (const p of parts) { out.set(p, at); at += p.byteLength }
  return out
}

async function gunzipCapped(bytes, max) {
  let stream
  try {
    stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
  } catch { throw new HttpError(400, 'invalid gzip') }
  try { return await readAllCapped(stream, max) }
  catch (e) {
    if (e instanceof HttpError) throw e
    throw new HttpError(400, 'invalid gzip')
  }
}

export async function readBody(request, { gzip = false, max = MAX_BODY } = {}) {
  const declared = request.headers.get('content-length')
  if (declared != null && Number(declared) > max) throw new HttpError(413, 'body too large')
  if (!request.body) return {}
  let rawBytes
  try { rawBytes = await readAllCapped(request.body, max) }
  catch (e) { if (e instanceof HttpError) throw e; throw new HttpError(400, 'invalid json') }
  if (!rawBytes.byteLength) return {}
  if (!/^application\/json\s*(;|$)/i.test(request.headers.get('content-type') || '')) {
    throw new HttpError(415, 'content-type must be application/json')
  }
  if (gzip) {
    const enc = String(request.headers.get('content-encoding') || '').trim().toLowerCase()
    if (enc === 'gzip') rawBytes = await gunzipCapped(rawBytes, max)
    else if (enc && enc !== 'identity') throw new HttpError(415, 'content-encoding must be gzip or none')
  }
  let body
  try { body = JSON.parse(new TextDecoder().decode(rawBytes)) }
  catch { throw new HttpError(400, 'invalid json') }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new HttpError(400, 'invalid json')
  return body
}

export async function readFormOrJson(request, max = 16384) {
  const bytes = await readAllCapped(request.body, max)
  const raw = new TextDecoder().decode(bytes)
  if (!raw) return new URLSearchParams()
  if (/json/i.test(request.headers.get('content-type') || '')) {
    try {
      const o = JSON.parse(raw)
      return new URLSearchParams(Object.entries(o || {}).map(([k, v]) => [k, String(v)]))
    } catch { return new URLSearchParams() }
  }
  return new URLSearchParams(raw)
}

export function cookieValues(request, name) {
  const out = []
  for (const c of String(request.headers.get('cookie') || '').split(';')) {
    const i = c.indexOf('=')
    if (i < 0) continue
    if (c.slice(0, i).trim() === name) out.push(c.slice(i + 1).trim())
  }
  return out
}

export function cookieToken(request, cfg) {
  const COOKIE = cfg.secure ? '__Host-gymsid' : 'gymsid'
  const LEGACY = 'gymsid'
  for (const name of (COOKIE === LEGACY ? [COOKIE] : [COOKIE, LEGACY])) {
    const vals = cookieValues(request, name)
    if (!vals.length) continue
    if (vals.some(v => v !== vals[0])) return null
    return vals[0]
  }
  return null
}

export function clientIp(request, cfg) {
  if (cfg.auditIp === 'off') return null
  const raw = String(request.headers.get('cf-connecting-ip') || '').trim()
    || String(request.headers.get('x-forwarded-for') || '').split(',')[0].trim()
    || String(request.headers.get('x-real-ip') || '').trim()
  const ip = raw.replace(/^\[|\]$/g, '').slice(0, 45)
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return null
  if (cfg.auditIp === 'full') return ip
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip.replace(/\.\d{1,3}$/, '.0/24')
  const g = ip.split(':').filter(Boolean).slice(0, 3).join(':')
  return g ? g + '::/48' : null
}

export function originMatches(a, b) {
  return String(a || '').replace(/\/+$/, '') === String(b || '').replace(/\/+$/, '')
}
