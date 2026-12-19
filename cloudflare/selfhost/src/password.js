// Password hashing for the optional password sign-in in a Worker.
// The Docker API uses Node scrypt (api/password.js) at 32 MiB per attempt, which exceeds the
// Workers free-plan CPU budget. This target keeps upstream's policy and record shape
// (user.pw = { h, set }) but stores PBKDF2-SHA-512 via native WebCrypto instead. Existing
// upstream scrypt hashes are deliberately not verified here; see docs/CLOUDFLARE.md.
import {
  passwordProblem, nameKey, normalizeEmail, passwordLength, MIN_LENGTH, MAX_LENGTH,
  makeResetCode, hashResetCode, resetCodeMatches, RESET_TTL_MS, maskEmail
} from '../../../api/password.js'
import { HttpError, b64urlToBytes, b64url, timingSafeEqualBytes } from './http.js'

export {
  passwordProblem, nameKey, normalizeEmail, passwordLength, MIN_LENGTH, MAX_LENGTH,
  makeResetCode, hashResetCode, resetCodeMatches, RESET_TTL_MS, maskEmail
}

export const POLICY_ERRORS = {
  'too-short': `the password needs at least ${MIN_LENGTH} characters`,
  'too-long': `the password can have at most ${MAX_LENGTH} characters`,
  'too-common': 'this password is too easy to guess'
}
export const EMAIL_ERRORS = {
  invalid: { error: 'that is not an e-mail address', code: 'email-invalid' },
  taken: { error: 'another profile already uses this e-mail address', code: 'email-taken' }
}
export const policyError = problem => new HttpError(400, POLICY_ERRORS[problem] || 'invalid password', problem)
export const validatePassword = (pw, name) => {
  const problem = passwordProblem(pw, name)
  if (problem) throw policyError(problem)
}
export const hasPassword = u => !!(u && u.pw && typeof u.pw.h === 'string')

const ITERATIONS = 100000
const SALT_BYTES = 16
const KEY_BITS = 256

const derive = async (password, salt) => {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(String(password).normalize('NFKC')), 'PBKDF2', false, ['deriveBits']
  )
  return new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-512', salt, iterations: ITERATIONS }, key, KEY_BITS
  ))
}

const parse = stored => {
  const m = /^\$pbkdf2-sha512\$v=1\$i=(\d+)\$([A-Za-z0-9+/=]+)\$([A-Za-z0-9+/=]+)$/.exec(String(stored || ''))
  if (!m) return null
  const iterations = Number(m[1])
  if (iterations !== ITERATIONS) return null
  const salt = bytesFromBase64(m[2])
  const hash = bytesFromBase64(m[3])
  if (!salt || !hash || salt.length < 8 || hash.length !== 32) return null
  return { salt, hash }
}

const bytesFromBase64 = s => {
  try {
    const bin = atob(s)
    const out = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
    return out
  } catch { return null }
}

const bytesToBase64 = bytes => {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s)
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES))
  const hash = await derive(password, salt)
  return `$pbkdf2-sha512$v=1$i=${ITERATIONS}$${bytesToBase64(salt)}$${bytesToBase64(hash)}`
}

export async function verifyPassword(password, stored) {
  if (typeof password !== 'string' || password.length > 1024) return false
  const real = parse(stored)
  // Same work for a missing or malformed hash, so response time does not say which names exist.
  const salt = real ? real.salt : new Uint8Array(SALT_BYTES)
  const expected = real ? real.hash : new Uint8Array(32)
  const actual = await derive(password, salt)
  return !!real && timingSafeEqualBytes(actual, expected)
}

export const normalizeEmailOrThrow = email => {
  const out = normalizeEmail(email)
  if (!out) throw new HttpError(400, EMAIL_ERRORS.invalid.error, EMAIL_ERRORS.invalid.code)
  return out
}
