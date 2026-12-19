// Upstream-compatible authentication for the Cloudflare deployment.
// Passkey / session / device-link / pairing shapes follow api/server.js; the D1 reference-check
// mutation pattern and PBKDF2 choice draw on linyuchao123/OpenGym cloudflare/ (AGPL-3.0-or-later).
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from '@simplewebauthn/server'
import {
  listPasskeys, addPasskeyRecord, renamePasskeyRecord, removePasskeyRecord, passkeyRemovalRefused,
  MAX_PASSKEYS, transportsOf
} from '../../../api/passkeys-store.js'
import {
  createDeviceLink, findDeviceLink, burnDeviceLink, dropDeviceLinks, recoveryLinkOf
} from '../../../api/device-link.js'
import { verifyError, isMisconfigured } from '../../../api/verify-error.js'
import { revokeTokens } from '../../../api/tokens.js'
import {
  HttpError, json, readBody, text, nowIso, randomBytes, b64url, b64urlToBytes, sha256hex,
  randomToken, randomHex, cookieToken, timingSafeEqualBytes
} from './http.js'
import {
  hashPassword, verifyPassword, passwordProblem, validatePassword, policyError, hasPassword,
  nameKey, normalizeEmail, EMAIL_ERRORS, POLICY_ERRORS, makeResetCode, hashResetCode,
  resetCodeMatches, RESET_TTL_MS, maskEmail, MIN_LENGTH, MAX_LENGTH
} from './password.js'
import { audit } from './audit.js'
import { deleteUserMedia } from './media.js'

export const WRONG = { error: 'wrong name or password', code: 'bad-credentials' }
export const LINK_INVALID = { error: 'that code is wrong, used or expired', code: 'link-invalid' }
const LIMIT = { error: `a profile can have at most ${MAX_PASSKEYS} passkeys`, code: 'passkey-limit' }
const PASSKEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
const SESSION_TTL_MS = cfg => cfg.sessionDays * 86400000

export async function sessionOf(repo, request, cfg) {
  const cookie = cookieToken(request, cfg)
  const auth = request.headers.get('authorization') || ''
  const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
  const tok = cookie || bearer
  if (!tok) return null
  const hash = await sha256hex(tok)
  const row = await repo.db.prepare(
    `SELECT s.body AS session, u.body AS user
     FROM documents s
     JOIN documents u ON u.scope='auth' AND u.id='user:'||json_extract(s.body,'$.uid')
     WHERE s.scope='auth' AND s.id=?`
  ).bind('session:' + hash).first()
  if (!row) return null
  let session, user
  try { session = JSON.parse(row.session); user = JSON.parse(row.user) }
  catch { return null }
  if (!session || !user) return null
  if (session.exp < Date.now() || user.disabled) return null
  if ((session.sv || 0) !== (user.sv || 0)) return null
  const isBearer = !cookie && !!bearer
  if (isBearer && session.native !== true) return null
  return { user, session, token: tok, hash, bearer: isBearer }
}

export async function publicUserForRepo(repo, cfg, user) {
  const { results } = await repo.db.prepare("SELECT body FROM documents WHERE scope='auth' AND id LIKE 'user:%'").bind().all()
  const users = results.map(r => { try { return JSON.parse(r.body) } catch { return null } }).filter(Boolean)
  const isAdmin = u => !!u && (u.admin === true || cfg.adminUids.includes(u.id))
  const flagged = users.find(u => u.owner === true && isAdmin(u))
  const fromEnv = cfg.adminUids.find(id => users.some(u => u.id === id))
  const owner = users.find(isAdmin)
  const ownerId = flagged?.id || fromEnv || owner?.id || null
  const pub = { id: user.id, name: user.name, admin: isAdmin(user) }
  if (isAdmin(user) && user.id === ownerId) pub.owner = true
  return pub
}

export class AuthStore {
  static async open(repo, request, cfg) {
    const snapshot = await repo.load('auth')
    const store = new AuthStore(repo, request, cfg, snapshot)
    await store.attach()
    return store
  }

  constructor(repo, request, cfg, snapshot) {
    this.repo = repo
    this.request = request
    this.cfg = cfg
    this.snapshot = snapshot
    this.ephemeral = new Map()
    this.extra = new Map()
    this.db = { users: [], creds: [], invites: [], deviceLinks: [], apiTokens: [], subs: [] }
    for (const [id, raw] of snapshot.rows) {
      let value
      try { value = JSON.parse(raw) } catch { this.extra.set(id, raw); continue }
      if (id.startsWith('session:') || id.startsWith('challenge:') || id.startsWith('pair:')) {
        this.ephemeral.set(id, value)
      } else if (id.startsWith('user:')) this.db.users.push(value)
      else if (id.startsWith('credential:')) this.db.creds.push(value)
      else if (id.startsWith('invite:')) this.db.invites.push(value)
      else if (id.startsWith('link:')) this.db.deviceLinks.push(value)
      else if (id.startsWith('token:')) this.db.apiTokens.push(value)
      else this.extra.set(id, raw)
    }
    this.user = null
    this.session = null
    this.token = null
    this.sessionHash = null
    this.bearer = false
  }

  async attach() {
    const cookie = cookieToken(this.request, this.cfg)
    const auth = this.request.headers.get('authorization') || ''
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : ''
    const tok = cookie || bearer
    if (!tok) return
    const hash = await sha256hex(tok)
    const session = this.ephemeral.get('session:' + hash)
    if (!session || session.exp < Date.now()) return
    const user = this.db.users.find(u => u.id === session.uid)
    if (!user || user.disabled || (session.sv || 0) !== (user.sv || 0)) return
    if (!cookie && bearer && session.native !== true) return
    this.user = user
    this.session = session
    this.token = tok
    this.sessionHash = hash
    this.bearer = !cookie && !!bearer
  }

  isAdmin(user = this.user) { return !!user && (user.admin === true || this.cfg.adminUids.includes(user.id)) }
  ownerId() {
    const flagged = this.db.users.find(u => u.owner === true && this.isAdmin(u))
    if (flagged) return flagged.id
    const fromEnv = this.cfg.adminUids.find(id => this.db.users.some(u => u.id === id))
    if (fromEnv) return fromEnv
    return this.db.users.find(u => this.isAdmin(u))?.id || null
  }
  isOwner(user = this.user) { return !!user && this.isAdmin(user) && user.id === this.ownerId() }
  publicUser(u) {
    const pub = { id: u.id, name: u.name, admin: this.isAdmin(u) }
    if (this.isOwner(u)) pub.owner = true
    return pub
  }
  need() { if (!this.user) throw new HttpError(401, 'not signed in'); return this.user }
  requireAdmin() {
    const u = this.need()
    if (!this.isAdmin(u)) throw new HttpError(403, 'forbidden')
    return u
  }
  requireOwner() {
    const u = this.requireAdmin()
    if (!this.isOwner(u)) throw new HttpError(403, 'only the owner can do this')
    return u
  }
  passkeyCount(u) { return this.db.creds.filter(c => c.userId === u.id).length }
  passwordWayIn(u) { return this.cfg.passwordLogin && hasPassword(u) }
  otherWaysIn(u) { return this.passwordWayIn(u) ? 1 : 0 }
  hasPassword(u) { return hasPassword(u) }
  passwordHolder(k) { return this.db.users.find(u => hasPassword(u) && nameKey(u.name) === k) || null }
  holdsName(u) { return hasPassword(u) || !!(u.pwReset && u.pwReset.exp > Date.now()) }
  nameTaken(name, exceptId) {
    const k = nameKey(name)
    return this.db.users.some(u => u.id !== exceptId && ((this.holdsName(u) && nameKey(u.name) === k) || u.email === k))
  }
  emailHolder(e) { return this.db.users.find(u => hasPassword(u) && u.email === e) || null }
  emailTaken(e, exceptId) { return this.db.users.some(u => u.id !== exceptId && (u.email === e || (this.holdsName(u) && nameKey(u.name) === e))) }
  loginTarget(body) {
    const onlyEmail = body.identifier === undefined && body.name === undefined
    const k = nameKey(text(body.identifier ?? body.name ?? body.email).slice(0, 300))
    if (!k) return null
    const resolve = () => (k.includes('@') ? this.emailHolder(k) : null) || (onlyEmail ? null : this.passwordHolder(k))
    const user = resolve()
    return { k, user, resolve, email: k.includes('@'), key: user ? 'acct:' + user.id : 'id:' + k }
  }
  passkeys(u) { return listPasskeys(this.db, u.id) }
  passkeyState(u) {
    const passkeys = this.passkeys(u)
    return { passkeys, password: this.passwordWayIn(u), lastWayIn: passkeys.length + this.otherWaysIn(u) <= 1 }
  }
  lastAdminLeaving(u) {
    return this.isAdmin(u) && this.db.users.length > 1 && this.db.users.filter(x => this.isAdmin(x)).length <= 1
  }
  claimFirstAdmin(user) {
    if (this.db.users.length !== 0) return
    if (this.cfg.firstUserAdmin || this.cfg.bootstrapCode) {
      user.admin = true
      user.owner = true
    }
  }

  cookieHeader(token) {
    const name = this.cfg.secure ? '__Host-gymsid' : 'gymsid'
    const maxAge = SESSION_TTL_MS(this.cfg) / 1000
    const fresh = `${name}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly;${this.cfg.secure ? ' Secure;' : ''} SameSite=${this.cfg.sameSite}`
    if (name === 'gymsid') return [fresh]
    return [fresh, `gymsid=; Path=/; Max-Age=0; HttpOnly;${this.cfg.secure ? ' Secure;' : ''} SameSite=${this.cfg.sameSite}`]
  }
  clearCookies() {
    const expire = name => `${name}=; Path=/; Max-Age=0; HttpOnly;${this.cfg.secure ? ' Secure;' : ''} SameSite=${this.cfg.sameSite}`
    return this.cfg.secure ? [expire('__Host-gymsid'), expire('gymsid')] : [expire('gymsid')]
  }
  async mintSession(user, native = false) {
    // Drop expired sessions and keep at most a bounded number per profile.
    const now = Date.now()
    for (const [id, s] of [...this.ephemeral]) {
      if (id.startsWith('session:') && s.exp < now) this.ephemeral.delete(id)
    }
    const mine = [...this.ephemeral].filter(([id, s]) => id.startsWith('session:') && s.uid === user.id)
    if (mine.length >= 20) {
      mine.sort((a, b) => (a[1].created || 0) - (b[1].created || 0))
      for (const [id] of mine.slice(0, mine.length - 19)) this.ephemeral.delete(id)
    }
    const token = randomToken(32)
    const hash = await sha256hex(token)
    this.ephemeral.set('session:' + hash, {
      uid: user.id, sv: user.sv || 0, exp: now + SESSION_TTL_MS(this.cfg), created: now, ...(native ? { native: true } : {})
    })
    return token
  }
  async createSessionRecord(user, native = false) {
    const now = Date.now()
    const token = randomToken(32)
    const hash = await sha256hex(token)
    await this.repo.putDocument('auth', 'session:' + hash, JSON.stringify({
      uid: user.id, sv: user.sv || 0, exp: now + SESSION_TTL_MS(this.cfg), created: now, ...(native ? { native: true } : {})
    }))
    return token
  }
  putChallenge(data) {
    const cid = randomToken(16)
    this.ephemeral.set('challenge:' + cid, { ...data, exp: Date.now() + 5 * 60 * 1000 })
    return cid
  }
  takeChallenge(cid) {
    const id = 'challenge:' + text(cid)
    const c = this.ephemeral.get(id)
    this.ephemeral.delete(id)
    if (!c || c.exp < Date.now()) return null
    return c
  }
  async save() {
    const nextRows = new Map(this.extra)
    for (const u of this.db.users) nextRows.set('user:' + u.id, JSON.stringify(u))
    for (const c of this.db.creds) nextRows.set('credential:' + c.id, JSON.stringify(c))
    for (const i of this.db.invites) nextRows.set('invite:' + i.code, JSON.stringify(i))
    for (const l of this.db.deviceLinks) nextRows.set('link:' + l.h, JSON.stringify(l))
    for (const r of this.db.apiTokens) nextRows.set('token:' + r.id, JSON.stringify(r))
    for (const [id, v] of this.ephemeral) nextRows.set(id, JSON.stringify(v))
    await this.repo.save(this.snapshot, nextRows)
  }
  dropSessionsOf(uid) {
    for (const [id, s] of [...this.ephemeral]) if (id.startsWith('session:') && s.uid === uid) this.ephemeral.delete(id)
    for (const [id, s] of [...this.ephemeral]) if (id.startsWith('pair:') && s.uid === uid) this.ephemeral.delete(id)
    dropDeviceLinks(this.db, uid)
  }
  removeAccount(uid) {
    this.db.users = this.db.users.filter(x => x.id !== uid)
    this.db.creds = this.db.creds.filter(c => c.userId === uid)
    this.db.apiTokens = this.db.apiTokens.filter(r => r.userId !== uid)
    dropDeviceLinks(this.db, uid)
    this.dropSessionsOf(uid)
  }

  verifyAnswer(e) {
    return {
      error: verifyError(e, { rpId: this.cfg.rpID, origin: this.cfg.origin }),
      ...(isMisconfigured(e) ? { code: 'origin-mismatch', expected: this.cfg.origin } : {})
    }
  }

  async verifyLoginAssertion(body, owner = null) {
    const c = this.takeChallenge(body.cid)
    if (!c || c.kind !== 'login') return { ok: false, status: 400, body: { error: 'challenge expired, try again', code: 'challenge-expired' } }
    const cred = this.db.creds.find(x => x.id === body.credential?.id)
    if (!cred || (owner && cred.userId !== owner.id)) {
      return { ok: false, status: 404, body: { error: 'unknown passkey, create a profile first', code: 'unknown-credential' } }
    }
    let verification
    try {
      verification = await verifyAuthenticationResponse({
        response: body.credential,
        expectedChallenge: c.challenge,
        expectedOrigin: this.cfg.origin,
        expectedRPID: this.cfg.rpID,
        requireUserVerification: false,
        credential: {
          id: cred.id,
          publicKey: b64urlToBytes(cred.publicKey),
          counter: cred.counter || 0,
          transports: cred.transports || []
        }
      })
    } catch (e) {
      return { ok: false, status: 400, body: this.verifyAnswer(e) }
    }
    if (!verification.verified) return { ok: false, status: 400, body: { error: 'not verified' } }
    cred.counter = verification.authenticationInfo.newCounter
    cred.lastUsed = nowIso()
    const user = this.db.users.find(u => u.id === cred.userId) || null
    return { ok: true, user, cred }
  }

  async verifyRegistration(body, c) {
    let verification
    try {
      verification = await verifyRegistrationResponse({
        response: body.credential,
        expectedChallenge: c.challenge,
        expectedOrigin: this.cfg.origin,
        expectedRPID: this.cfg.rpID,
        requireUserVerification: false
      })
    } catch (e) {
      return { ok: false, body: this.verifyAnswer(e) }
    }
    if (!verification.verified) return { ok: false, body: { error: 'not verified' } }
    const cred = verification.registrationInfo.credential
    return {
      ok: true,
      cred: {
        id: cred.id,
        publicKey: b64url(cred.publicKey instanceof Uint8Array ? cred.publicKey : new Uint8Array(cred.publicKey)),
        counter: cred.counter || 0,
        transports: transportsOf(body.credential?.response?.transports),
        name: body.name
      }
    }
  }

  async proveOwner(body, act) {
    if (body.credential) {
      const r = await this.verifyLoginAssertion(body, this.user)
      if (!r.ok) {
        await audit(this.repo, this.cfg, this.request, 'auth.proof.fail', { ok: false, user: this.user, msg: 'step-up-failed', act })
        throw new HttpError(403, 'the passkey could not be verified', 'passkey')
      }
      return 'passkey'
    }
    if (!this.passwordWayIn(this.user)) {
      throw new HttpError(403, 'confirm with your passkey first', 'passkey-required')
    }
    const current = typeof body.current === 'string' ? body.current : ''
    if (!current) throw new HttpError(403, 'enter your current password', 'current-required')
    await this.repo.throttle('proof:' + this.user.id, 20, 300)
    const ok = await verifyPassword(current, this.user.pw?.h)
    if (!ok) {
      await audit(this.repo, this.cfg, this.request, 'auth.proof.fail', { ok: false, user: this.user, msg: 'bad-current', act })
      throw new HttpError(403, 'your current password is not right', 'current-wrong')
    }
    return 'password'
  }

  async moreOptions(user) {
    return generateRegistrationOptions({
      rpName: this.cfg.rpName,
      rpID: this.cfg.rpID,
      userID: new TextEncoder().encode(user.id),
      userName: user.name,
      userDisplayName: user.name,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
      excludeCredentials: this.db.creds.filter(c => c.userId === user.id).map(c => ({ id: c.id, transports: c.transports || [] }))
    })
  }

  inviteFor(code) {
    return this.db.invites.find(i => i.code === code && !i.usedBy && !i.revoked) || null
  }
  signupRule(first, code) {
    if (first && this.cfg.bootstrapCode) return code === this.cfg.bootstrapCode ? { ok: true, bootstrap: true } : { ok: false }
    if (!this.cfg.inviteOnly) return { ok: true, invite: null }
    const invite = this.inviteFor(code)
    return invite ? { ok: true, invite } : { ok: false }
  }

  async handle(key, url) {
    const cfg = this.cfg
    const request = this.request
    const body = () => readBody(request)

    if (key === 'GET /api/account/passkeys') {
      const u = this.need()
      return json({ ...this.passkeyState(u), ...(this.lastAdminLeaving(u) ? { deleteBlocked: 'last-admin' } : {}) })
    }
    if (key === 'POST /api/account/passkeys/options') {
      const u = this.need()
      if (this.passkeyCount(u) >= MAX_PASSKEYS) return json(LIMIT, 409)
      const b = await body()
      const proof = await this.proveOwner(b, 'passkey-add')
      const options = await this.moreOptions(u)
      const cid = this.putChallenge({ challenge: options.challenge, uid: u.id, kind: 'add', sv: u.sv || 0, proof })
      await this.save()
      return json({ cid, options })
    }
    if (key === 'POST /api/account/passkeys/verify') {
      const u = this.need()
      const b = await body()
      const c = this.takeChallenge(b.cid)
      if (!c || c.kind !== 'add' || c.uid !== u.id) {
        await audit(this.repo, cfg, request, 'auth.passkey.fail', { ok: false, user: u, msg: 'challenge-expired' })
        return json({ error: 'challenge expired, try again', code: 'challenge-expired' }, 400)
      }
      const v = await this.verifyRegistration(b, c)
      if (!v.ok) {
        await audit(this.repo, cfg, request, 'auth.passkey.fail', { ok: false, user: u, msg: 'verify-error' })
        return json(v.body, 400)
      }
      if ((u.sv || 0) !== c.sv) return json({ error: 'not signed in' }, 401)
      const added = addPasskeyRecord(this.db, u.id, v.cred)
      if (added.error) return json({ error: added.error, code: added.code }, 409)
      await this.save()
      await audit(this.repo, cfg, request, 'auth.passkey.add', { user: u, msg: c.proof })
      return json({ ok: true, ...this.passkeyState(u) })
    }
    if (key === 'POST /api/account/passkeys/rename') {
      const u = this.need()
      const b = await body()
      const r = renamePasskeyRecord(this.db, u.id, text(b.id), b.name)
      if (r.error) return json({ error: r.error, code: r.code }, 404)
      await this.save()
      return json({ ok: true, ...this.passkeyState(u) })
    }
    if (key === 'DELETE /api/account/passkeys') {
      const u = this.need()
      const id = url.searchParams.get('id') || ''
      const b = await body()
      const refused = passkeyRemovalRefused(this.db, u.id, id, this.otherWaysIn(u))
      if (refused) return json({ error: refused.error, code: refused.code }, refused.code === 'last-way-in' ? 409 : 404)
      const proof = await this.proveOwner(b, 'passkey-remove')
      const r = removePasskeyRecord(this.db, u.id, id, this.otherWaysIn(u))
      if (r.error) return json({ error: r.error, code: r.code }, r.code === 'last-way-in' ? 409 : 404)
      dropDeviceLinks(this.db, u.id)
      await this.save()
      await audit(this.repo, cfg, request, 'auth.passkey.remove', { user: u, msg: r.row?.name || null })
      return json({ ok: true, ...this.passkeyState(u) })
    }
    if (key === 'POST /api/account/device-link') {
      const u = this.need()
      const b = await body()
      if (this.passkeyCount(u) >= MAX_PASSKEYS) return json(LIMIT, 409)
      const proof = await this.proveOwner(b, 'device-link')
      const { code, link } = createDeviceLink(this.db, u.id)
      await this.save()
      await audit(this.repo, cfg, request, 'auth.link.create', { user: u, msg: proof })
      return json({ code, expires: link.exp })
    }
    if (key === 'POST /api/device-link/options') {
      const b = await body()
      const link = findDeviceLink(this.db, text(b.code))
      if (!link) return json(LINK_INVALID, 400)
      const user = this.db.users.find(u => u.id === link.userId)
      if (!user || user.disabled) return json(LINK_INVALID, 400)
      if (link.kind !== 'recovery' && this.passkeyCount(user) >= MAX_PASSKEYS) return json(LIMIT, 409)
      const options = await this.moreOptions(user)
      const cid = this.putChallenge({ challenge: options.challenge, uid: user.id, kind: 'link', lh: link.h })
      await this.save()
      return json({ cid, options, id: user.id, name: user.name, ...(link.kind === 'recovery' ? { recovery: true } : {}) })
    }
    if (key === 'POST /api/device-link/verify') {
      const b = await body()
      const code = text(b.code)
      const c = this.takeChallenge(b.cid)
      const link = findDeviceLink(this.db, code)
      if (!link) return json(LINK_INVALID, 400)
      if (!c || c.kind !== 'link' || c.lh !== link.h || c.uid !== link.userId) {
        return json({ error: 'challenge expired, try again', code: 'challenge-expired' }, 400)
      }
      const owner = this.db.users.find(u => u.id === link.userId)
      if (!owner || owner.disabled) return json(LINK_INVALID, 400)
      const v = await this.verifyRegistration(b, c)
      if (!v.ok) return json(v.body, 400)
      const user = this.db.users.find(u => u.id === link.userId)
      if (findDeviceLink(this.db, code) !== link || !user || user.disabled) return json(LINK_INVALID, 400)
      const recovery = link.kind === 'recovery'
      if (recovery && this.passkeyCount(user) >= MAX_PASSKEYS) {
        const oldest = this.passkeys(user).slice().sort((a, b) => String(a.lastUsed || a.created || '').localeCompare(String(b.lastUsed || b.created || '')))[0]
        if (oldest) removePasskeyRecord(this.db, user.id, oldest.id, 1)
      }
      const added = addPasskeyRecord(this.db, user.id, v.cred)
      if (added.error) return json({ error: added.error, code: added.code }, 409)
      added.row.lastUsed = added.row.created
      burnDeviceLink(this.db, link)
      const token = await this.mintSession(user)
      await this.save()
      await audit(this.repo, cfg, request, recovery ? 'auth.recovery.ok' : 'auth.link.ok', { user, msg: added.row.name || null })
      return json({ user: this.publicUser(user) }, 200, { 'Set-Cookie': this.cookieHeader(token) })
    }
    if (key === 'POST /api/pair/create') {
      const u = this.need()
      const b = await body()
      const proof = await this.proveOwner(b, 'pair')
      for (const [id, v] of [...this.ephemeral]) if (id.startsWith('pair:') && v.uid === u.id) this.ephemeral.delete(id)
      const code = Array.from(randomBytes(8), b => PAIRKEY_ALPHABET[b % PAIRKEY_ALPHABET.length]).join('')
      const hash = await sha256hex(code)
      this.ephemeral.set('pair:' + hash, { uid: u.id, sv: u.sv || 0, exp: Date.now() + 5 * 60 * 1000 })
      await this.save()
      await audit(this.repo, cfg, request, 'auth.pair.create', { user: u, msg: proof })
      return json({ code })
    }
    if (key === 'POST /api/pair/redeem') {
      const b = await body()
      const addr = request.headers.get('cf-connecting-ip') || 'local'
      await this.repo.throttle('native-pair:' + addr, 10, 300)
      const code = text(b.code).trim().toUpperCase()
      const hash = await sha256hex(code)
      const pair = this.ephemeral.get('pair:' + hash)
      if (pair) this.ephemeral.delete('pair:' + hash)
      const user = pair && this.db.users.find(u => u.id === pair.uid)
      if (!pair || pair.exp < Date.now() || !user || user.disabled || (pair.sv || 0) !== (user.sv || 0)) {
        await audit(this.repo, cfg, request, 'auth.pair.fail', { ok: false, msg: 'code-invalid' })
        return json({ error: 'invalid or expired code', code: 'pair-invalid' }, 400)
      }
      const token = await this.mintSession(user, true)
      await this.save()
      await audit(this.repo, cfg, request, 'auth.pair.ok', { user })
      return json({ token, user: this.publicUser(user) })
    }

    if (key === 'GET /api/account/password') return this.accountPasswordGet()
    if (key === 'POST /api/account/password') return this.accountPasswordSet(url)
    if (key === 'DELETE /api/account/password') return this.accountPasswordDelete()
    if (key === 'POST /api/account/email' || key === 'DELETE /api/account/email') return this.accountEmail(key)
    if (key === 'POST /api/login/password') return this.loginPassword()
    if (key === 'POST /api/register/password') return this.registerPassword()
    if (key === 'POST /api/login/password-reset') return this.loginPasswordReset()
    if (key === 'POST /api/account/delete') return this.accountDelete()
    if (key === 'POST /api/logout') return this.logout()
    if (key === 'POST /api/logout/all') return this.logoutAll()
    if (key === 'GET /api/inviter') {
      const u = this.need()
      const inv = this.db.invites.find(i => i.code === u.invitedBy)
      return json({ inviterId: inv?.createdBy || null })
    }
    return null
  }

  async accountDelete() {
    const u = this.need()
    const b = await readBody(this.request)
    if (typeof b.name !== 'string' || b.name.trim() !== u.name) {
      return json({ error: 'type the account name to confirm', code: 'confirm-name' }, 400)
    }
    if (this.lastAdminLeaving(u)) return json({ error: 'the last admin cannot leave while other profiles remain', code: 'last-admin' }, 409)
    const proof = this.bearer && !this.passwordWayIn(u) ? 'device' : await this.proveOwner(b, 'account-delete')
    this.removeAccount(u.id)
    await this.save()
    await this.repo.deleteState(u.id)
    await deleteUserMedia(this.repo, this.mediaBucket, u.id)
    await audit(this.repo, this.cfg, this.request, 'auth.account.delete', { user: u, msg: proof })
    return json({ ok: true }, 200, { 'Set-Cookie': this.clearCookies() })
  }

  async logout() {
    if (this.sessionHash) {
      this.ephemeral.delete('session:' + this.sessionHash)
      await this.save()
      if (this.user) await audit(this.repo, this.cfg, this.request, 'auth.logout', { user: this.user })
    }
    return json({ ok: true }, 200, { 'Set-Cookie': this.clearCookies() })
  }

  async logoutAll() {
    const u = this.need()
    u.sv = (u.sv || 0) + 1
    this.dropSessionsOf(u.id)
    revokeTokens(this.db, u.id)
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.logout.all', { user: u })
    return json({ ok: true }, 200, { 'Set-Cookie': this.clearCookies() })
  }

  async accountPasswordGet() {
    const u = this.need()
    return json({
      set: hasPassword(u), setAt: u.pw?.set || null, passkeys: this.passkeyCount(u),
      name: u.name, nameTaken: this.nameTaken(u.name, u.id), email: u.email || null
    })
  }

  async accountPasswordSet() {
    const u = this.need()
    const b = await readBody(this.request)
    validatePassword(b.next, u.name)
    if (this.nameTaken(u.name, u.id)) return json({ error: 'another profile already signs in with this name', code: 'name-taken' }, 409)
    const proof = await this.proveOwner(b, 'password')
    const h = await hashPassword(b.next)
    const first = !hasPassword(u)
    u.pw = { h, set: nowIso() }
    delete u.pwReset
    u.sv = (u.sv || 0) + 1
    this.dropSessionsOf(u.id)
    const token = await this.mintSession(u, this.bearer)
    await this.save()
    await audit(this.repo, this.cfg, this.request, first ? 'auth.password.set' : 'auth.password.change', { user: u, msg: proof })
    if (this.bearer) return json({ ok: true, token })
    return json({ ok: true }, 200, { 'Set-Cookie': this.cookieHeader(token) })
  }

  async accountPasswordDelete() {
    const u = this.need()
    const b = await readBody(this.request)
    if (!hasPassword(u)) return json({ ok: true })
    if (!this.passkeyCount(u)) return json({ error: 'the password is the only way into this profile', code: 'last-way-in' }, 409)
    const proof = await this.proveOwner(b, 'password-remove')
    if (!hasPassword(u)) return json({ ok: true })
    if (!this.passkeyCount(u)) return json({ error: 'the password is the only way into this profile', code: 'last-way-in' }, 409)
    delete u.pw
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.password.remove', { user: u, msg: proof })
    return json({ ok: true })
  }

  async accountEmail(key) {
    const u = this.need()
    const b = await readBody(this.request)
    if (key === 'DELETE /api/account/email' || b.email == null || (typeof b.email === 'string' && b.email.trim() === '')) {
      if (!u.email) return json({ ok: true, email: null })
      await this.proveOwner(b, 'email-remove')
      delete u.email
      await this.save()
      return json({ ok: true, email: null })
    }
    const email = normalizeEmail(b.email)
    if (!email) return json(EMAIL_ERRORS.invalid, 400)
    if (email === u.email) return json({ ok: true, email })
    await this.proveOwner(b, 'email')
    if (this.emailTaken(email, u.id)) return json(EMAIL_ERRORS.taken, 409)
    u.email = email
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.email.set', { user: u, msg: maskEmail(email) })
    return json({ ok: true, email })
  }

  async loginPassword() {
    const b = await readBody(this.request)
    const target = this.loginTarget(b)
    const pw = typeof b.password === 'string' ? b.password : ''
    if (!target || !pw) return json({ error: 'name and password required', code: 'missing' }, 400)
    const addr = this.request.headers.get('cf-connecting-ip') || 'local'
    await this.repo.throttle('auth-password-ip:' + addr, 30, 300)
    await this.repo.throttle('auth-password:' + target.key, 8, 300)
    const user = target.user
    const ok = await verifyPassword(pw, user?.pw?.h)
    if (!ok || !user || user.disabled) {
      await audit(this.repo, this.cfg, this.request, 'auth.password.fail', { ok: false, msg: user ? 'bad-password' : (target.email ? 'unknown-email' : 'unknown-name') })
      return json(WRONG, 401)
    }
    const token = await this.mintSession(user)
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.password.ok', { user })
    return json({ user: this.publicUser(user) }, 200, { 'Set-Cookie': this.cookieHeader(token) })
  }

  async registerPassword() {
    const b = await readBody(this.request)
    const name = text(b.name).trim().slice(0, 40)
    if (!name) return json({ error: 'name required', code: 'missing' }, 400)
    const code = text(b.code).trim().toUpperCase()
    const first = this.db.users.length === 0
    const rule = this.signupRule(first, code)
    if (!rule.ok) {
      await audit(this.repo, this.cfg, this.request, 'auth.register.denied', { ok: false, name, msg: 'invite-rejected' })
      return json({ error: 'a valid invite code is required', code: 'invite' }, 403)
    }
    validatePassword(b.password, name)
    if (this.nameTaken(name)) return json({ error: 'another profile already signs in with this name', code: 'name-taken' }, 409)
    const hasEmail = typeof b.email === 'string' && b.email.trim() !== ''
    const email = hasEmail ? normalizeEmail(b.email) : null
    if (hasEmail && !email) return json(EMAIL_ERRORS.invalid, 400)
    if (email && this.emailTaken(email)) return json(EMAIL_ERRORS.taken, 409)
    const h = await hashPassword(b.password)
    const created = nowIso()
    const user = { id: b64url(randomBytes(12)), name, created, pw: { h, set: created }, ...(email ? { email } : {}) }
    if (rule.invite) {
      user.invitedBy = rule.invite.code
      rule.invite.usedBy = user.id
      rule.invite.usedAt = created
    }
    this.claimFirstAdmin(user)
    this.db.users.push(user)
    const token = await this.mintSession(user)
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.register.ok', { user, msg: rule.invite ? rule.invite.code + ' · password' : 'password' })
    return json({ user: this.publicUser(user) }, 200, { 'Set-Cookie': this.cookieHeader(token) })
  }

  async loginPasswordReset() {
    const b = await readBody(this.request)
    const k = nameKey(text(b.identifier ?? b.name ?? b.email).slice(0, 300))
    const code = text(b.code).slice(0, 64)
    if (!k || !code) return json({ error: 'name and code required', code: 'missing' }, 400)
    const user = this.db.users.find(u => u.pwReset && (nameKey(u.name) === k || u.email === k) && resetCodeMatches(code, u.pwReset)) || null
    if (!user) return json({ error: 'that reset code is wrong or has expired', code: 'reset-invalid' }, 400)
    if (user.disabled) return json({ error: 'this account has been disabled', code: 'disabled' }, 403)
    validatePassword(b.next, user.name)
    if (this.nameTaken(user.name, user.id)) return json({ error: 'another profile already signs in with this name', code: 'name-taken' }, 409)
    const h = await hashPassword(b.next)
    user.pw = { h, set: nowIso() }
    delete user.pwReset
    user.sv = (user.sv || 0) + 1
    this.dropSessionsOf(user.id)
    const token = await this.mintSession(user)
    await this.save()
    await audit(this.repo, this.cfg, this.request, 'auth.password.reset', { user })
    return json({ user: this.publicUser(user) }, 200, { 'Set-Cookie': this.cookieHeader(token) })
  }
}

// Pair codes use the same unambiguous alphabet as upstream.
const PAIRKEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'

export async function authRoute(store, key, url) {
  return store.handle(key, url)
}

// Registration/login ceremonies live outside the store's route table because they need
// simplewebauthn and the shared challenge/document write path.
export async function handlePasskeyCeremony(repo, request, cfg, key) {
  const store = await AuthStore.open(repo, request, cfg)
  const body = () => readBody(request)
  if (key === 'POST /api/register/options') {
    const b = await body()
    const name = text(b.name).trim().slice(0, 40)
    if (!name) return json({ error: 'name required' }, 400)
    const code = text(b.code).trim().toUpperCase()
    const first = store.db.users.length === 0
    const rule = store.signupRule(first, code)
    if (!rule.ok) {
      await audit(repo, cfg, request, 'auth.register.denied', { ok: false, name, msg: 'invite-rejected' })
      return json({ error: 'a valid invite code is required', code: 'invite' }, 403)
    }
    const uid = b64url(randomBytes(12))
    const options = await generateRegistrationOptions({
      rpName: cfg.rpName, rpID: cfg.rpID,
      userID: new TextEncoder().encode(uid), userName: name, userDisplayName: name,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
      excludeCredentials: []
    })
    const cid = store.putChallenge({ kind: 'register', challenge: options.challenge, name, uid, code, first })
    await store.save()
    return json({ cid, options })
  }
  if (key === 'POST /api/register/verify') {
    const b = await body()
    const c = store.takeChallenge(b.cid)
    if (!c || c.kind !== 'register' || !c.uid) {
      await audit(repo, cfg, request, 'auth.register.fail', { ok: false, msg: 'challenge-expired' })
      return json({ error: 'challenge expired, try again', code: 'challenge-expired' }, 400)
    }
    const v = await store.verifyRegistration(b, c)
    if (!v.ok) {
      await audit(repo, cfg, request, 'auth.register.fail', { ok: false, name: c.name, msg: 'verify-error' })
      return json(v.body, 400)
    }
    if (store.db.creds.some(x => x.id === v.cred.id)) {
      await audit(repo, cfg, request, 'auth.register.fail', { ok: false, name: c.name, msg: 'credential-exists' })
      return json({ error: 'credential already registered' }, 409)
    }
    const first = store.db.users.length === 0
    const rule = store.signupRule(c.first ? first : false, c.code)
    if (!rule.ok) {
      await audit(repo, cfg, request, 'auth.register.fail', { ok: false, name: c.name, msg: 'invite-invalid' })
      return json({ error: 'invite code is no longer valid, ask for a new one', code: 'invite' }, 403)
    }
    const user = { id: c.uid, name: c.name, created: nowIso() }
    if (rule.invite) {
      rule.invite.usedBy = user.id
      rule.invite.usedAt = user.created
      user.invitedBy = rule.invite.code
    }
    store.claimFirstAdmin(user)
    store.db.users.push(user)
    store.db.creds.push({
      id: v.cred.id, userId: user.id, publicKey: v.cred.publicKey,
      counter: v.cred.counter || 0, transports: v.cred.transports || [],
      created: user.created, lastUsed: user.created
    })
    const token = await store.mintSession(user)
    await store.save()
    await audit(repo, cfg, request, 'auth.register.ok', { user, msg: rule.invite ? rule.invite.code : null })
    return json({ user: store.publicUser(user) }, 200, { 'Set-Cookie': store.cookieHeader(token) })
  }
  if (key === 'POST /api/login/options') {
    const options = await generateAuthenticationOptions({ rpID: cfg.rpID, userVerification: 'preferred', allowCredentials: [] })
    const cid = store.putChallenge({ kind: 'login', challenge: options.challenge })
    await store.save()
    return json({ cid, options })
  }
  if (key === 'POST /api/login/verify') {
    const b = await body()
    const r = await store.verifyLoginAssertion(b)
    if (!r.ok) {
      await audit(repo, cfg, request, 'auth.login.fail', { ok: false, msg: r.status === 404 ? 'unknown-credential' : 'verify-error' })
      return json(r.body, r.status)
    }
    if (!r.user) return json({ error: 'user missing' }, 500)
    if (r.user.disabled) {
      await audit(repo, cfg, request, 'auth.login.fail', { ok: false, user: r.user, msg: 'account-disabled' })
      return json({ error: 'this account has been disabled', code: 'disabled' }, 403)
    }
    const token = await store.mintSession(r.user)
    await store.save()
    await audit(repo, cfg, request, 'auth.login.ok', { user: r.user })
    return json({ user: store.publicUser(r.user) }, 200, { 'Set-Cookie': store.cookieHeader(token) })
  }
  return null
}

export { resetCodeMatches, makeResetCode, hashResetCode, RESET_TTL_MS, policyError, maskEmail }
