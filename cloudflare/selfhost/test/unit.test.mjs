import { test } from 'node:test'
import assert from 'node:assert/strict'
import { hashPassword, verifyPassword, validatePassword, passwordProblem } from '../src/password.js'
import { sniffMedia, referencedHashes } from '../src/media.js'
import { settings, mediaLimits } from '../src/config.js'
import { forClient, validateStateForPut } from '../src/sync.js'
import * as M from '../../../api/test/media-samples.mjs'

test('password policy and Worker PBKDF2 format', async () => {
  assert.equal(passwordProblem('1234567890', 'Someone'), 'too-common')
  assert.equal(passwordProblem('short', 'Someone'), 'too-short')
  assert.throws(() => validatePassword('short', 'Someone'), /at least 10/)
  const h = await hashPassword('Mountain-橙子-train!78')
  assert.match(h, /^\$pbkdf2-sha512\$v=1\$i=100000\$/)
  assert.equal(await verifyPassword('Mountain-橙子-train!78', h), true)
  assert.equal(await verifyPassword('Mountain-橙子-train!79', h), false)
  // Upstream Node scrypt hashes are deliberately not verified by the Worker runtime.
  assert.equal(await verifyPassword('anything', '$scrypt$v=1$ln=15,r=8,p=1$AAAA$BBBB'), false)
})

test('media magic-byte sniffing and reference hashes', () => {
  assert.equal(sniffMedia(M.jpeg()).mime, 'image/jpeg')
  assert.equal(sniffMedia(M.png()).mime, 'image/png')
  assert.equal(sniffMedia(M.gif()).mime, 'image/gif')
  assert.equal(sniffMedia(M.webp()).mime, 'image/webp')
  assert.equal(sniffMedia(M.wav()).mime, 'audio/wav')
  assert.equal(sniffMedia(M.wav(100, 3)), null)
  assert.equal(sniffMedia(M.mp4()).mime, 'video/mp4')
  assert.equal(sniffMedia(M.mp4({ brand: 'qt  ' })).mime, 'video/quicktime')
  assert.equal(sniffMedia(M.ebml('webm')).mime, 'video/webm')
  assert.equal(sniffMedia(M.ebml('matroska')), null)
  assert.equal(sniffMedia(M.svg()), null)
  assert.equal(sniffMedia(M.html()), null)
  assert.equal(sniffMedia(M.pdf()), null)
  const a = 'a'.repeat(64), b = 'b'.repeat(64)
  const refs = referencedHashes({
    customEx: [{ media: { hash: a } }],
    workouts: [{ media: [{ hash: b, poster: { hash: a } }], entries: [{ sets: [{ media: [{ hash: b }] }] }] }],
    avatar: { m: { hash: a } },
    sounds: [{ m: { hash: b } }]
  })
  assert.deepEqual([...refs].sort(), [a, b])
})

test('settings and media limits preserve upstream env names with Worker-safe defaults', () => {
  const cfg = settings({ ORIGIN: 'https://gym.example.com', RP_ID: 'gym.example.com', MEDIA: {}, MEDIA_QUOTA_MB: '0.1' }, { url: 'https://gym.example.com/api/config' })
  assert.equal(cfg.secure, true)
  assert.equal(cfg.rpID, 'gym.example.com')
  assert.equal(cfg.media.enabled, true)
  assert.equal(cfg.media.quotaMB, 0.1)
  assert.equal(cfg.media.videoMB, 25)
  const noBinding = mediaLimits({ MEDIA_UPLOADS: '1' }, false)
  assert.equal(noBinding.enabled, false)
  const off = mediaLimits({ MEDIA_UPLOADS: '0' }, true)
  assert.equal(off.enabled, false)
})

test('sync client shaping and PUT validation', () => {
  const s = { a: 1, _unstamped: {}, _prior: {} }
  assert.deepEqual(forClient(s), { a: 1 })
  assert.equal(forClient(null), null)
  assert.throws(() => validateStateForPut({ state: {} }), /state required/)
  assert.throws(() => validateStateForPut({ state: [] }), /invalid state/)
  assert.throws(() => validateStateForPut({ state: { workouts: 'nope' } }), /invalid state/)
  const ok = validateStateForPut({ state: { workouts: [{ id: 'w' }, null, 'x'], routines: [{}] } })
  assert.deepEqual(ok.workouts, [{ id: 'w' }])
  assert.deepEqual(ok.routines, [{}])
})
