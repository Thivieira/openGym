import { test } from 'node:test'
import assert from 'node:assert/strict'
import zlib from 'node:zlib'
import crypto from 'node:crypto'
import { Client as ModernClient, StreamableHTTPClientTransport as ModernTransport } from '@modelcontextprotocol/client'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import { startServer, signupPasskey } from './helpers.mjs'
import { softPasskey } from './soft-passkey.mjs'
import * as M from '../../../api/test/media-samples.mjs'

test('Cloudflare self-host runtime: auth, sync, media, permissions, tokens, MCP, export/import', async t => {
  const s = await startServer({ vars: { MEDIA_QUOTA_MB: '0.1' } })
  t.after(() => s.close())
  const jar = { admin: '', bob: '', pw: '' }
  let admin, bob, adminKey

  await t.test('health, config, static assets, range clips, CSRF and CORS', async () => {
    const health = await s.request('GET', '/api/health')
    assert.equal(health.status, 200)
    assert.equal(health.data.ok, true)
    assert.equal(health.data.hosting, 'cloudflare')
    const cfg = await s.request('GET', '/api/config')
    assert.equal(cfg.data.invite_only, true)
    assert.equal(cfg.data.password_login, true)
    assert.equal(cfg.data.signed_in, false)
    assert.equal(cfg.data.media.videoMB, 25)
    assert.equal(cfg.data.media.quotaMB, 0.1)
    const root = await s.request('GET', '/')
    assert.equal(root.status, 200)
    assert.match(String(root.data), /openGym Cloudflare test/)
    const clip = await fetch(s.origin + '/exercise-media/clip/99999.mp4', { headers: { Range: 'bytes=0-3' } })
    assert.equal(clip.status, 206)
    assert.equal(clip.headers.get('content-range'), 'bytes 0-3/36')
    assert.equal(await clip.text(), '0123')
    const csrf = await s.request('POST', '/api/login/options', {}, '', { Origin: 'https://evil.test' })
    assert.equal(csrf.status, 403)
    assert.equal(csrf.data.code, 'origin-mismatch')
    const pre = await fetch(s.origin + '/api/pair/redeem', {
      method: 'OPTIONS',
      headers: { Origin: 'capacitor://localhost', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type', 'Access-Control-Request-Private-Network': 'true' }
    })
    assert.equal(pre.status, 204)
    assert.equal(pre.headers.get('access-control-allow-origin'), 'capacitor://localhost')
    assert.equal(pre.headers.get('access-control-allow-private-network'), 'true')
    assert.equal(pre.headers.get('access-control-allow-credentials'), null)
    const evil = await fetch(s.origin + '/api/pair/redeem', {
      method: 'OPTIONS',
      headers: { Origin: 'https://evil.test', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Private-Network': 'true' }
    })
    assert.equal(evil.status, 204)
    assert.equal(evil.headers.get('access-control-allow-private-network'), null)
  })

  await t.test('passkey bootstrap, invite-only registration and sessions', async () => {
    const opt = await s.request('POST', '/api/register/options', { name: 'Admin', code: 'LOCAL-QA-ONLY' })
    assert.equal(opt.status, 200)
    adminKey = softPasskey()
    const reg = await s.request('POST', '/api/register/verify', {
      cid: opt.data.cid,
      credential: adminKey.attestation(opt.data.options.challenge, { origin: s.origin })
    })
    assert.equal(reg.status, 200, JSON.stringify(reg.data))
    assert.equal(reg.data.user.admin, true)
    assert.equal(reg.data.user.owner, true)
    assert.match(reg.setCookie.join(' '), /HttpOnly/)
    assert.match(reg.setCookie.join(' '), /SameSite=Lax/)
    assert.doesNotMatch(reg.setCookie.join(' '), /Secure/)
    admin = reg.data.user
    jar.admin = reg.cookie
    assert.equal((await s.request('POST', '/api/register/options', { name: 'Intruder', code: 'LOCAL-QA-ONLY' })).status, 403)
    const me = await s.request('GET', '/api/me', undefined, jar.admin)
    assert.equal(me.status, 200)
    assert.equal(me.data.user.id, admin.id)
    const invite = await s.request('POST', '/api/admin/invites/new', { note: 'bob' }, jar.admin)
    assert.equal(invite.status, 200)
    const inviteCode = invite.data.invite.code
    bob = await signupPasskey(s, 'Bob', inviteCode)
    assert.equal(bob.data.user.admin, false)
    jar.bob = bob.cookie
    assert.equal((await s.request('POST', '/api/register/options', { name: 'Again', code: inviteCode })).status, 403)
    const inviter = await s.request('GET', '/api/inviter', undefined, jar.bob)
    assert.equal(inviter.data.inviterId, admin.id)

    // Sign out everywhere kills the old session; fresh login works and replay of the old challenge fails.
    const out = await s.request('POST', '/api/logout/all', {}, jar.admin)
    assert.equal(out.status, 200)
    const old = await s.request('GET', '/api/me', undefined, jar.admin)
    assert.equal(old.status, 401)
    const loginOpt = await s.request('POST', '/api/login/options', {})
    assert.equal(loginOpt.status, 200)
    const assertion = { cid: loginOpt.data.cid, credential: adminKey.assertion(loginOpt.data.options.challenge, { origin: s.origin }) }
    const login = await s.request('POST', '/api/login/verify', assertion)
    assert.equal(login.status, 200, JSON.stringify(login.data))
    jar.admin = login.cookie
    assert.equal((await s.request('POST', '/api/login/verify', assertion)).status, 400)
    assert.equal((await s.request('POST', '/api/login/verify', { cid: (await s.request('POST', '/api/login/options', {})).data.cid, credential: adminKey.assertion('wrong-challenge', { origin: s.origin }) })).status, 400)
    // A browser session cookie must not be accepted as a paired Bearer token.
    const tok = jar.admin.split('=').slice(1).join('=')
    const asBearer = await s.request('GET', '/api/me', undefined, '', { Authorization: 'Bearer ' + tok, Cookie: '' })
    assert.equal(asBearer.status, 401)
  })

  await t.test('device links add a passkey and removePasskey keeps the last way in', async () => {
    const opt = await s.request('POST', '/api/login/options', {})
    const proof = { cid: opt.data.cid, credential: adminKey.assertion(opt.data.options.challenge, { origin: s.origin }) }
    const link = await s.request('POST', '/api/account/device-link', proof, jar.admin)
    assert.equal(link.status, 200, JSON.stringify(link.data))
    const more = await s.request('POST', '/api/device-link/options', { code: link.data.code })
    assert.equal(more.status, 200)
    const second = softPasskey()
    const added = await s.request('POST', '/api/device-link/verify', {
      code: link.data.code, cid: more.data.cid, name: 'second device',
      credential: second.attestation(more.data.options.challenge, { origin: s.origin })
    })
    assert.equal(added.status, 200, JSON.stringify(added.data))
    assert.equal(added.data.user.id, admin.id)
    assert.equal((await s.request('POST', '/api/device-link/options', { code: link.data.code })).status, 400)
    const list = await s.request('GET', '/api/account/passkeys', undefined, jar.admin)
    assert.equal(list.data.passkeys.length, 2)
    assert.equal(list.data.lastWayIn, false)
  })

  await t.test('native pairing, bearer auth, CORS and sync revisions', async () => {
    const proofOpt = await s.request('POST', '/api/login/options', {})
    const pair = await s.request('POST', '/api/pair/create', {
      cid: proofOpt.data.cid,
      credential: adminKey.assertion(proofOpt.data.options.challenge, { origin: s.origin })
    }, jar.admin)
    assert.equal(pair.status, 200, JSON.stringify(pair.data))
    const redeem = await s.request('POST', '/api/pair/redeem', { code: pair.data.code }, '', { Origin: 'capacitor://localhost' })
    assert.equal(redeem.status, 200, JSON.stringify(redeem.data))
    assert.ok(redeem.data.token)
    assert.equal(redeem.data.user.id, admin.id)
    assert.equal((await s.request('POST', '/api/pair/redeem', { code: pair.data.code })).status, 400)
    const bearer = { Authorization: 'Bearer ' + redeem.data.token, Origin: 'capacitor://localhost' }
    const me = await s.request('GET', '/api/me', undefined, '', bearer)
    assert.equal(me.status, 200)
    assert.equal(me.headers.get('access-control-allow-origin'), 'capacitor://localhost')

    assert.deepEqual((await s.request('GET', '/api/data', undefined, '', bearer)).data, { state: null, rev: 0 })
    const state = { _ts: 100, workouts: [{ id: 'w1', d: '2026-09-01' }], routines: [], active: { id: 'running' } }
    const first = await s.request('PUT', '/api/data', { state, baseRev: 0 }, '', bearer)
    assert.equal(first.status, 200, JSON.stringify(first.data))
    assert.equal(first.data.rev, 1)
    assert.equal(first.data.ts, 100)
    const got = await s.request('GET', '/api/data', undefined, '', bearer)
    assert.equal(got.data.rev, 1)
    assert.equal(got.data.state._rev, 1)
    assert.equal('active' in got.data.state, false)
    assert.equal(got.data.state.workouts[0].id, 'w1')
    const conflict = await s.request('PUT', '/api/data', { state: { _ts: 200, workouts: [], routines: [] }, baseRev: 0 }, '', bearer)
    assert.equal(conflict.status, 409)
    assert.equal(conflict.data.error, 'conflict')
    assert.equal(conflict.data.state.workouts[0].id, 'w1')
    // baseWid conflict even with matching rev
    const staleWid = await s.request('PUT', '/api/data', { state: { _ts: 201, workouts: [], routines: [] }, baseRev: 1, baseWid: 'not-the-last-wid' }, '', bearer)
    assert.equal(staleWid.status, 409)
    // legacy overwrite without baseRev
    const overwrite = await s.request('PUT', '/api/data', { state: { _ts: 300, routines: [{ id: 'r1', name: 'Push', ex: [] }], workouts: [] } }, '', bearer)
    assert.equal(overwrite.status, 200)
    assert.equal(overwrite.data.rev, 2)
    // gzip push
    const gz = zlib.gzipSync(JSON.stringify({ state: { _ts: 400, routines: [{ id: 'r1', name: 'Push', ex: [] }], workouts: [{ id: 'w2', d: '2026-09-02' }] }, baseRev: 2 }))
    const gzRes = await s.request('PUT', '/api/data', gz, '', { ...bearer, 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' })
    assert.equal(gzRes.status, 200, JSON.stringify(gzRes.data))
    assert.equal(gzRes.data.rev, 3)
    const badEnc = await s.request('PUT', '/api/data', JSON.stringify({ state: { routines: [], workouts: [] } }), '', { ...bearer, 'Content-Encoding': 'br' })
    assert.equal(badEnc.status, 415)
    const bomb = zlib.gzipSync(JSON.stringify({ state: { routines: [], workouts: [], pad: 'x'.repeat(6 * 1024 * 1024) }, baseRev: 3 }))
    assert.equal((await s.request('PUT', '/api/data', bomb, '', { ...bearer, 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' })).status, 413)
    assert.equal((await s.request('PUT', '/api/data', { state: {}, baseRev: 3 }, '', bearer)).status, 400)
    assert.equal((await s.request('PUT', '/api/data', { state: { workouts: 'nope' }, baseRev: 3 }, '', bearer)).status, 400)
    // Chunked state larger than one 128 KiB D1 chunk.
    const big = await s.request('PUT', '/api/data', { state: { _ts: 500, routines: [], workouts: [], blob: 'y'.repeat(400 * 1024) }, baseRev: 3 }, '', bearer)
    assert.equal(big.status, 200, JSON.stringify(big.data))
    const bigGot = await s.request('GET', '/api/data', undefined, '', bearer)
    assert.equal(bigGot.data.state.blob.length, 400 * 1024)
    // Atomic race: two writes over the same revision, one wins one gets 409.
    const raceBody = n => ({ state: { _ts: 600 + n, routines: [], workouts: [] }, baseRev: big.data.rev })
    const [ra, rb] = await Promise.all([
      s.request('PUT', '/api/data', raceBody(1), '', bearer),
      s.request('PUT', '/api/data', raceBody(2), '', bearer)
    ])
    assert.deepEqual([ra.status, rb.status].sort(), [200, 409], JSON.stringify([ra.data, rb.data]))
  })

  await t.test('admin permissions, invite lifecycle, disable/role and audit', async () => {
    assert.equal((await s.request('GET', '/api/admin/users')).status, 401)
    assert.equal((await s.request('GET', '/api/admin/users', undefined, jar.bob)).status, 403)
    assert.equal((await s.request('POST', '/api/admin/invites/new', {}, jar.bob)).status, 403)
    assert.equal((await s.request('POST', '/api/admin/user/role', { id: bob.data.user.id, admin: true }, jar.bob)).status, 403)
    const users = await s.request('GET', '/api/admin/users', undefined, jar.admin)
    assert.equal(users.status, 200)
    assert.equal(users.data.users.length, 2)
    assert.equal(users.data.invite_only, true)
    const det = await s.request('GET', '/api/admin/user?id=' + bob.data.user.id, undefined, jar.admin)
    assert.equal(det.status, 200)
    assert.equal(det.data.data_view, false)
    assert.equal(det.data.counts.workouts, 0)
    assert.equal(det.data.workouts, undefined)
    const invite = await s.request('POST', '/api/admin/invites/new', { note: 'revoke me' }, jar.admin)
    const rev = await s.request('POST', '/api/admin/invites/revoke', { code: invite.data.invite.code }, jar.admin)
    assert.equal(rev.status, 200)
    assert.equal((await s.request('POST', '/api/admin/user/disable', { id: admin.id, disabled: true }, jar.admin)).status, 400)
    const dis = await s.request('POST', '/api/admin/user/disable', { id: bob.data.user.id, disabled: true }, jar.admin)
    assert.equal(dis.status, 200)
    assert.equal((await s.request('GET', '/api/me', undefined, jar.bob)).status, 401)
    assert.equal((await s.request('POST', '/api/admin/user/disable', { id: bob.data.user.id, disabled: false }, jar.admin)).status, 200)
    const bobOpt = await s.request('POST', '/api/login/options', {})
    const bobLogin = await s.request('POST', '/api/login/verify', { cid: bobOpt.data.cid, credential: bob.key.assertion(bobOpt.data.options.challenge, { origin: s.origin }) })
    assert.equal(bobLogin.status, 200)
    jar.bob = bobLogin.cookie
    assert.equal((await s.request('GET', '/api/admin/user/delete', {}, jar.admin)).status, 404)
    const audit = await s.request('GET', '/api/admin/audit?limit=20', undefined, jar.admin)
    assert.equal(audit.status, 200)
    assert.ok(audit.data.events.length > 0)
    assert.ok(audit.data.events.some(e => e.ev === 'auth.register.ok'))
  })

  await t.test('private R2 media uploads, ownership, quota and sweep', async () => {
    const a = M.jpeg(12000)
    const hash = M.sha(a)
    assert.equal((await s.request('PUT', '/api/media/' + hash, a, jar.bob)).status, 201)
    assert.equal((await s.request('GET', '/api/media/' + hash, undefined, jar.admin)).status, 404)
    const up = await s.request('PUT', '/api/media/' + hash, a, jar.admin, { 'Content-Type': 'image/jpeg' })
    assert.equal(up.status, 201, JSON.stringify(up.data))
    assert.equal(up.data.hash, hash)
    const again = await s.request('PUT', '/api/media/' + hash, a, jar.admin, { 'Content-Type': 'image/jpeg' })
    assert.equal(again.status, 200)
    assert.equal(again.data.existed, true)
    const got = await fetch(s.origin + '/api/media/' + hash, { headers: { Cookie: jar.admin } })
    assert.equal(got.status, 200)
    assert.equal(got.headers.get('content-security-policy'), "default-src 'none'; sandbox")
    assert.equal(got.headers.get('x-content-type-options'), 'nosniff')
    assert.deepEqual(new Uint8Array(await got.arrayBuffer()), new Uint8Array(a))
    const miss = await s.request('POST', '/api/media/missing', { hashes: [hash, 'a'.repeat(64)] }, jar.admin)
    assert.deepEqual(miss.data.missing, ['a'.repeat(64)])
    assert.equal(miss.data.usage.count, 1)
    assert.equal((await s.request('PUT', '/api/media/' + 'b'.repeat(64), a, jar.admin, { 'Content-Type': 'image/jpeg' })).status, 400)
    const badType = Buffer.from('not media at all')
    assert.equal((await s.request('PUT', '/api/media/' + M.sha(badType), badType, jar.admin, { 'Content-Type': 'image/jpeg' })).status, 415)
    assert.equal((await s.request('PUT', '/api/media/' + hash, a, jar.admin, { 'Content-Type': 'image/jpeg', 'X-OpenGym-Account': bob.data.user.id })).status, 409)
    const tooBig = M.jpeg(120000)
    const quotaRes = await s.request('PUT', '/api/media/' + M.sha(tooBig), tooBig, jar.admin, { 'Content-Type': 'image/jpeg' })
    assert.equal(quotaRes.status, 413)
    assert.equal(quotaRes.data.code, 'media-quota')
    // Video: synthetic valid MP4 lands; over-duration is refused.
    const vid = M.mp4({ seconds: 3 })
    const vup = await s.request('PUT', '/api/media/' + M.sha(vid), vid, jar.admin, { 'Content-Type': 'video/mp4' })
    assert.equal(vup.status, 201, JSON.stringify(vup.data))
    const longVid = M.mp4({ seconds: 120 })
    const lres = await s.request('PUT', '/api/media/' + M.sha(longVid), longVid, jar.admin, { 'Content-Type': 'video/mp4' })
    assert.equal(lres.status, 413)
    assert.equal(lres.data.code, 'media-too-long')
    // Sweep removes unreferenced, keeps referenced.
    const keepBytes = M.jpeg(3000)
    const keepHash = M.sha(keepBytes)
    assert.equal((await s.request('PUT', '/api/media/' + keepHash, keepBytes, jar.admin, { 'Content-Type': 'image/jpeg' })).status, 201)
    const cur = await s.request('GET', '/api/data', undefined, jar.admin)
    const nextState = { ...cur.data.state, customEx: [{ id: 'c1', name: 'x', media: { hash: keepHash, kind: 'image', mime: 'image/jpeg', size: 3000 } }] }
    assert.equal((await s.request('PUT', '/api/data', { state: nextState, baseRev: cur.data.rev }, jar.admin)).status, 200)
    const sweep = await s.request('POST', '/api/media/sweep', {}, jar.admin)
    assert.equal(sweep.status, 200, JSON.stringify(sweep.data))
    assert.ok(sweep.data.removed >= 2)
    assert.equal((await s.request('GET', '/api/media/' + hash, undefined, jar.admin)).status, 404)
    assert.equal((await s.request('GET', '/api/media/' + keepHash, undefined, jar.admin)).status, 200)
  })

  await t.test('optional password sign-in, proof and admin reset', async () => {
    const inv = await s.request('POST', '/api/admin/invites/new', {}, jar.admin)
    const pw = 'Mountain-橙子-train!78'
    const reg = await s.request('POST', '/api/register/password', { name: 'Pat', password: pw, code: inv.data.invite.code, email: 'pat@example.test' })
    assert.equal(reg.status, 200, JSON.stringify(reg.data))
    jar.pw = reg.cookie
    assert.equal(reg.data.user.admin, false)
    assert.equal((await s.request('POST', '/api/register/password', { name: 'Pat', password: pw, code: inv.data.invite.code })).status, 403)
    assert.equal((await s.request('POST', '/api/login/password', { name: 'pat@example.test', password: 'wrong' })).status, 401)
    const login = await s.request('POST', '/api/login/password', { name: 'PAT@example.test', password: pw })
    assert.equal(login.status, 200)
    jar.pw = login.cookie
    assert.equal((await s.request('POST', '/api/account/password', { next: 'Another-long-pass!456' }, jar.pw)).status, 403)
    const changed = await s.request('POST', '/api/account/password', { current: pw, next: 'Sunshine-河流-coach!97' }, jar.pw)
    assert.equal(changed.status, 200, JSON.stringify(changed.data))
    jar.pw = changed.cookie
    assert.equal((await s.request('POST', '/api/account/password', { current: 'Sunshine-河流-coach!97', next: 'Third-long-pass!789' }, jar.pw)).status, 200)
    const reset = await s.request('POST', '/api/admin/user/password-reset', { id: reg.data.user.id }, jar.admin)
    assert.equal(reset.status, 200, JSON.stringify(reset.data))
    const redeemed = await s.request('POST', '/api/login/password-reset', { name: 'Pat', code: reset.data.code, next: 'Reset-long-pass!111' })
    assert.equal(redeemed.status, 200, JSON.stringify(redeemed.data))
    assert.equal((await s.request('POST', '/api/login/password-reset', { name: 'Pat', code: reset.data.code, next: 'Reset-long-pass!111' })).status, 400)
  })

  await t.test('account deletion and admin user deletion clean auth, state and media', async () => {
    const inv1 = await s.request('POST', '/api/admin/invites/new', {}, jar.admin)
    const temp = await signupPasskey(s, 'Temp User', inv1.data.invite.code)
    const tempCookie = temp.cookie
    const tempId = temp.data.user.id
    const bytes = M.jpeg(2200)
    const hash = M.sha(bytes)
    assert.equal((await s.request('PUT', '/api/media/' + hash, bytes, tempCookie, { 'Content-Type': 'image/jpeg' })).status, 201)
    const st = { unit: 'kg', routines: [], workouts: [{ id: 'w-temp', d: '2026-12-02' }], bodyweight: [], _ts: 10 }
    assert.equal((await s.request('PUT', '/api/data', { state: st, baseRev: 0 }, tempCookie)).status, 200)
    const proofOpt = await s.request('POST', '/api/login/options', {})
    const del = await s.request('POST', '/api/account/delete', {
      name: 'Temp User', cid: proofOpt.data.cid,
      credential: temp.key.assertion(proofOpt.data.options.challenge, { origin: s.origin })
    }, tempCookie)
    assert.equal(del.status, 200, JSON.stringify(del.data))
    assert.equal((await s.request('GET', '/api/me', undefined, tempCookie)).status, 401)
    assert.equal((await s.request('GET', '/api/media/' + hash, undefined, tempCookie)).status, 401)
    const exp = await s.request('GET', '/api/admin/export', undefined, jar.admin)
    assert.equal(exp.data.states.some(x => x.uid === tempId), false)
    assert.equal(exp.data.auth.some(x => x.id === 'user:' + tempId), false)
    assert.equal(exp.data.media.some(x => x.owner === tempId), false)

    const inv2 = await s.request('POST', '/api/admin/invites/new', {}, jar.admin)
    const doomed = await signupPasskey(s, 'Doomed', inv2.data.invite.code)
    assert.equal((await s.request('POST', '/api/admin/user/delete', { id: doomed.data.user.id }, jar.admin)).status, 200)
    const users = await s.request('GET', '/api/admin/users', undefined, jar.admin)
    assert.equal(users.data.users.some(u => u.id === doomed.data.user.id), false)
  })

  await t.test('API tokens and authenticated remote MCP read/write/scopes/revocation', async () => {
    // Seed a state with a routine and workout for MCP tools.
    const cur = await s.request('GET', '/api/data', undefined, jar.admin)
    const state = {
      ...cur.data.state,
      unit: 'kg', routines: [{ id: 'r1', name: 'Ana push', ex: [{ id: '0025', sets: 3, reps: 5, weight: 100, mode: 'reps', restSec: 180, _ts: 1000 }], _ts: 1000 }],
      week: { 1: ['r1'] },
      workouts: [{ id: 'w-old', d: '2026-10-13', start: 1760371200000, end: 1760374800000, routineIds: ['r1'], routineId: 'r1', name: 'Ana day', prs: [], entries: [{ id: '0025', sets: [{ w: 100, r: 5, done: true }], topW: 100, target: null }] }],
      bodyweight: [], customEx: [],
      measurements: [{ d: '2026-10-13', t: 1000, weight: 80 }],
      coach: { chat: [{ text: 'private' }] }, _ts: 1000
    }
    const put = await s.request('PUT', '/api/data', { state, baseRev: cur.data.rev }, jar.admin)
    assert.equal(put.status, 200, JSON.stringify(put.data))

    assert.equal((await s.request('GET', '/api/tokens')).status, 401)
    const made = await s.request('POST', '/api/tokens', { name: 'MCP test', scopes: { workouts: 'view', plans: 'view', bodyweight: 'apply', measurements: 'off', notes: 'off' }, days: 30 }, jar.admin)
    assert.equal(made.status, 200, JSON.stringify(made.data))
    assert.match(made.data.token, /^ogt_[A-Za-z0-9_-]{43}$/)
    const token = made.data.token
    const me = await s.request('GET', '/api/token/me', undefined, '', { Authorization: 'Bearer ' + token, Origin: undefined })
    assert.equal(me.status, 200)
    assert.equal(me.data.token.scopes.bodyweight, 'apply')
    const data = await s.request('GET', '/api/token/data', undefined, '', { Authorization: 'Bearer ' + token, Origin: undefined })
    assert.ok(data.data.state.workouts.length)
    assert.ok(data.data.state.routines.length)
    assert.equal(data.data.state.measurements, undefined)
    assert.equal(data.data.state.coach, undefined)
    const forbidden = await s.request('PUT', '/api/token/data', { state: { measurements: [] }, baseRev: data.data.rev }, '', { Authorization: 'Bearer ' + token, Origin: undefined })
    assert.equal(forbidden.status, 403)
    assert.equal(forbidden.data.code, 'scope')

    // MCP rejects missing/invalid/paired-session credentials.
    const noToken = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, '', { Origin: s.origin, Accept: 'application/json, text/event-stream' })
    assert.equal(noToken.status, 401)
    assert.match(noToken.headers.get('www-authenticate'), /^Bearer /)
    const badOrigin = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, '', { Origin: 'https://evil.test', Authorization: 'Bearer ' + token, Accept: 'application/json, text/event-stream' })
    assert.equal(badOrigin.status, 403)
    const health = await s.request('GET', '/mcp/health')
    assert.equal(health.status, 200)

    const client = new Client({ name: 'test', version: '1' })
    await client.connect(new StreamableHTTPClientTransport(new URL(s.origin + '/mcp'), { requestInit: { headers: { Authorization: 'Bearer ' + token } } }))
    const names = (await client.listTools()).tools.map(x => x.name).sort()
    assert.ok(names.includes('list_workouts'))
    assert.ok(names.includes('list_routines'))
    assert.ok(names.includes('get_attendance'))
    assert.ok(names.includes('suggest_progression'))
    assert.ok(names.includes('log_bodyweight'))
    assert.equal(names.includes('log_workout'), false)
    assert.equal(names.includes('update_workout'), false)
    assert.equal(names.includes('apply_week_plan'), false)
    assert.equal(names.includes('apply_calendar_week'), false)
    // A fresh modern client needs discovery and the requested read only.
    const methods = []
    const modern = new ModernClient({ name: 'modern', version: '1' }, { versionNegotiation: { mode: 'auto' } })
    await modern.connect(new ModernTransport(new URL(s.origin + '/mcp'), {
      requestInit: { headers: { Authorization: 'Bearer ' + token } },
      fetch: async (url, init) => {
        methods.push(init.method === 'POST' ? JSON.parse(init.body).method : init.method)
        const response = await fetch(url, init)
        const method = methods.at(-1)
        if (method === 'server/discover' || method === 'tools/list') {
          assert.equal(response.headers.get('cache-control'), 'private, max-age=60, must-revalidate')
          const vary = response.headers.get('vary').toLowerCase().split(/,\s*/)
          for (const field of ['authorization', 'mcp-method', 'mcp-protocol-version', 'accept', 'origin']) assert.ok(vary.includes(field))
          const { result } = await response.clone().json()
          assert.equal(result.cacheScope, 'private')
          assert.equal(result.ttlMs, 60000)
        } else {
          assert.equal(response.headers.get('cache-control'), 'no-store')
          if (method === 'tools/call') {
            const headers = new Headers(init.headers)
            headers.set('MCP-Method', 'tools/list')
            const mismatch = await fetch(url, { ...init, headers })
            assert.equal(mismatch.headers.get('cache-control'), 'no-store')
            assert.ok((await mismatch.json()).error)
          }
        }
        return response
      }
    }))
    try {
      const week = await modern.callTool({ name: 'get_week_plan', arguments: { start_date: '2026-12-21', timezone: 'America/Sao_Paulo' } })
      assert.equal(JSON.parse(week.content[0].text).days[0].date, '2026-12-21')
      assert.deepEqual(methods, ['server/discover', 'tools/call'])
      assert.deepEqual((await modern.listTools()).tools.map(t => t.name).sort(), names)
    } finally { await modern.close() }
    // Calling a tool the token's scopes do not allow is refused on the api side too.
    const denied = await s.request('PUT', '/api/token/data', {
      state: { workouts: [{ id: 'bad', d: '2026-10-20', entries: [] }] }, baseRev: data.data.rev
    }, '', { Authorization: 'Bearer ' + token, Origin: undefined })
    assert.equal(denied.status, 403)
    assert.equal(denied.data.code, 'scope')
    const callText = async (name, args = {}) => {
      const r = await client.callTool({ name, arguments: args })
      const body = r.content[0].text
      return r.isError ? { error: body } : JSON.parse(body)
    }
    const workouts = await callText('list_workouts')
    assert.match(JSON.stringify(workouts), /Ana day/)
    const searched = await callText('search_exercises', { query: 'squat', limit: 3 })
    assert.ok(searched.exercises.length > 0)
    const logged = await callText('log_bodyweight', { weight: 78.2, date: '2026-12-01', time: '08:00' })
    assert.equal(logged.saved, true, JSON.stringify(logged))
    const after = await s.request('GET', '/api/data', undefined, jar.admin)
    assert.ok(after.data.state.bodyweight.some(b => b.d === '2026-12-01' && b.w === 78.2))
    await client.close()

    const revoke = await s.request('POST', '/api/tokens/revoke', { id: made.data.id }, jar.admin)
    assert.equal(revoke.data.revoked, 1)
    const revoked = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, '', { Origin: s.origin, Authorization: 'Bearer ' + token, Accept: 'application/json, text/event-stream' })
    assert.equal(revoked.status, 401)
  })

  await t.test('remote MCP OAuth: discovery, DCR, PKCE, token, refresh and revoke', async () => {
    const meta = await s.request('GET', '/.well-known/oauth-authorization-server')
    assert.equal(meta.status, 200)
    assert.equal(meta.data.authorization_endpoint, s.origin + '/api/oauth/authorize')
    assert.equal(meta.data.token_endpoint, s.origin + '/api/oauth/token')
    assert.equal(meta.data.revocation_endpoint, s.origin + '/api/oauth/revoke')
    assert.deepEqual(meta.data.code_challenge_methods_supported, ['S256'])
    const resource = await s.request('GET', '/.well-known/oauth-protected-resource/mcp')
    assert.equal(resource.status, 200)
    assert.equal(resource.data.resource, s.origin + '/mcp')
    assert.equal(resource.data.authorization_servers[0], s.origin)
    const openid = await s.request('GET', '/.well-known/openid-configuration')
    assert.equal(openid.data.issuer, s.origin)
    const mcp401 = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list' }, '', { Origin: s.origin, Accept: 'application/json, text/event-stream' })
    assert.equal(mcp401.status, 401)
    assert.match(mcp401.headers.get('www-authenticate'), /resource_metadata="[^"]*\/\.well-known\/oauth-protected-resource\/mcp"/)

    const redirect = 'https://claude.ai/api/mcp/auth_callback'
    const badReg = await s.request('POST', '/api/oauth/register', { redirect_uris: ['http://evil.example/cb'] }, '', { Origin: undefined })
    assert.equal(badReg.status, 400)
    const reg = await s.request('POST', '/api/oauth/register', { client_name: 'Claude', redirect_uris: [redirect], grant_types: ['authorization_code', 'refresh_token'] }, '', { Origin: undefined })
    assert.equal(reg.status, 201, JSON.stringify(reg.data))
    const clientId = reg.data.client_id
    assert.match(clientId, /^ogc_/)

    const pkce = () => {
      const v = crypto.randomBytes(32).toString('base64url')
      return { v, c: crypto.createHash('sha256').update(v).digest('base64url') }
    }
    const authorize = async (extra = {}) => {
      const { v, c } = pkce()
      const q = new URLSearchParams({
        client_id: clientId, redirect_uri: redirect, response_type: 'code',
        code_challenge: c, code_challenge_method: 'S256', state: 'st8',
        scope: 'workouts:view plans:apply bodyweight:view offline_access', resource: s.origin + '/mcp', ...extra
      })
      const raw = await fetch(s.origin + '/api/oauth/authorize?' + q.toString(), { redirect: 'manual' })
      const res = { status: raw.status, headers: raw.headers }
      const id = res.headers.get('location')?.split('/#/connect/')[1]
      return { v, c, res, id }
    }
    const plain = await authorize({ code_challenge_method: 'plain' })
    assert.equal(plain.res.status, 302)
    assert.match(plain.res.headers.get('location'), /error=invalid_request/)
    const wrongResource = await authorize({ resource: 'https://evil.example/mcp' })
    assert.match(wrongResource.res.headers.get('location'), /error=invalid_target/)

    const noSession = await s.request('GET', '/api/oauth/request?id=x', undefined, '', { Origin: undefined })
    assert.equal(noSession.status, 401)
    const flow = await authorize()
    assert.equal(flow.res.status, 302)
    assert.ok(flow.id)
    const asked = await s.request('GET', '/api/oauth/request?id=' + flow.id, undefined, jar.admin)
    assert.equal(asked.status, 200, JSON.stringify(asked.data))
    assert.equal(asked.data.client, 'Claude')
    assert.equal(asked.data.assistant, 'claude')
    assert.deepEqual(asked.data.scopes, { workouts: 'view', plans: 'apply', bodyweight: 'view', measurements: 'off', notes: 'off' })
    const approved = await s.request('POST', '/api/oauth/approve', { id: flow.id, scopes: asked.data.scopes, days: 0 }, jar.admin)
    assert.equal(approved.status, 200, JSON.stringify(approved.data))
    const back = new URL(approved.data.redirect)
    assert.equal(back.origin + back.pathname, redirect)
    assert.equal(back.searchParams.get('state'), 'st8')
    assert.equal(back.searchParams.get('iss'), s.origin)
    const code = back.searchParams.get('code')
    assert.ok(code)
    const againReq = await s.request('GET', '/api/oauth/request?id=' + flow.id, undefined, jar.admin)
    assert.equal(againReq.status, 404)

    const tokenPost = async fields => {
      const res = await fetch(s.origin + '/api/oauth/token', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields).toString()
      })
      let data = null
      try { data = await res.json() } catch {}
      return { status: res.status, data, headers: res.headers }
    }
    // A wrong verifier consumes the one-time code and issues nothing.
    const wrong = await tokenPost({ grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: redirect, code_verifier: pkce().v })
    assert.equal(wrong.status, 400)
    assert.equal(wrong.data.error, 'invalid_grant')
    const replay = await tokenPost({ grant_type: 'authorization_code', code, client_id: clientId, redirect_uri: redirect, code_verifier: flow.v })
    assert.equal(replay.status, 400)

    const flow2 = await authorize()
    const approved2 = await s.request('POST', '/api/oauth/approve', { id: flow2.id, scopes: asked.data.scopes, days: 0 }, jar.admin)
    const code2 = new URL(approved2.data.redirect).searchParams.get('code')
    const noVerifier = await tokenPost({ grant_type: 'authorization_code', code: code2, client_id: clientId, redirect_uri: redirect, code_verifier: 'x'.repeat(43) })
    assert.equal(noVerifier.status, 400)

    const flow3 = await authorize()
    const approved3 = await s.request('POST', '/api/oauth/approve', { id: flow3.id, scopes: asked.data.scopes, days: 0 }, jar.admin)
    const code3 = new URL(approved3.data.redirect).searchParams.get('code')
    const exchanged = await tokenPost({ grant_type: 'authorization_code', code: code3, client_id: clientId, redirect_uri: redirect, code_verifier: flow3.v })
    assert.equal(exchanged.status, 200, JSON.stringify(exchanged.data))
    assert.match(exchanged.data.access_token, /^ogt_[A-Za-z0-9_-]{43}$/)
    assert.match(exchanged.data.refresh_token, /^ogr_/)
    assert.equal(exchanged.data.token_type, 'Bearer')
    assert.equal(exchanged.data.scope, 'workouts:view plans:apply bodyweight:view')
    const mcpCall = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, '', { Authorization: 'Bearer ' + exchanged.data.access_token, Accept: 'application/json, text/event-stream' })
    assert.equal(mcpCall.status, 200)
    const listed = (await s.request('GET', '/api/tokens', undefined, jar.admin)).data.tokens.find(x => x.connector)
    assert.ok(listed)
    assert.equal(listed.connector.assistant, 'claude')

    const refreshed = await tokenPost({ grant_type: 'refresh_token', refresh_token: exchanged.data.refresh_token, client_id: clientId })
    assert.equal(refreshed.status, 200, JSON.stringify(refreshed.data))
    assert.notEqual(refreshed.data.access_token, exchanged.data.access_token)
    assert.notEqual(refreshed.data.refresh_token, exchanged.data.refresh_token)
    const oldAccess = await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, '', { Authorization: 'Bearer ' + exchanged.data.access_token, Accept: 'application/json, text/event-stream' })
    assert.equal(oldAccess.status, 401)

    // RFC 7009: revoking the refresh token ends the connection; unknown values still answer 200.
    const revoke = await fetch(s.origin + '/api/oauth/revoke', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: refreshed.data.refresh_token }).toString()
    })
    assert.equal(revoke.status, 200)
    assert.equal((await s.request('POST', '/mcp', { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }, '', { Authorization: 'Bearer ' + refreshed.data.access_token, Accept: 'application/json, text/event-stream' })).status, 401)
    const reuse = await tokenPost({ grant_type: 'refresh_token', refresh_token: refreshed.data.refresh_token, client_id: clientId })
    assert.equal(reuse.status, 400)
    const unknown = await fetch(s.origin + '/api/oauth/revoke', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'token=ogr_unknown'
    })
    assert.equal(unknown.status, 200)

    // Deny and invalid days/scopes are refused without minting a token.
    const flow4 = await authorize()
    assert.equal((await s.request('POST', '/api/oauth/approve', { id: flow4.id, scopes: { workouts: 'off', plans: 'off', bodyweight: 'off', measurements: 'off', notes: 'off' }, days: 30 }, jar.admin)).status, 400)
    const denied = await s.request('POST', '/api/oauth/deny', { id: flow4.id }, jar.admin)
    assert.equal(denied.status, 200)
    assert.match(denied.data.redirect, /error=access_denied/)
  })

  await t.test('conversational workout management through Worker MCP: week plan, preview, log, history, correction', async () => {
    const doc = await s.request('GET', '/api/data', undefined, jar.admin)
    assert.equal(doc.status, 200)
    const startRev = doc.data.rev
    const startWorkouts = (doc.data.state?.workouts || []).length
    const made = await s.request('POST', '/api/tokens', {
      name: 'MCP workout flow', days: 30,
      scopes: { workouts: 'apply', plans: 'apply', bodyweight: 'view', measurements: 'off', notes: 'off' }
    }, jar.admin)
    assert.equal(made.status, 200, JSON.stringify(made.data))
    const token = made.data.token
    const client = new Client({ name: 'workflow', version: '1' })
    await client.connect(new StreamableHTTPClientTransport(new URL(s.origin + '/mcp'), { requestInit: { headers: { Authorization: 'Bearer ' + token } } }))
    const call = async (name, args = {}) => {
      const r = await client.callTool({ name, arguments: args })
      const body = r.content[0].text
      if (r.isError) throw new Error(name + ': ' + body)
      return JSON.parse(body)
    }
    try {
      const names = (await client.listTools()).tools.map(x => x.name)
      for (const n of ['apply_calendar_week', 'apply_week_plan', 'update_workout', 'suggest_progression', 'get_attendance', 'log_workout']) assert.ok(names.includes(n), n)

      const sq = await call('search_exercises', { query: 'squat', limit: 1 })
      const plank = await call('search_exercises', { query: 'plank', limit: 1 })
      const squatId = sq.exercises[0].id
      const plankId = plank.exercises.find(x => /plank/i.test(x.name))?.id || plank.exercises[0].id
      const now = new Date()
      const iso = now.getFullYear() + '-' + String(now.getMonth() + 1).padStart(2, '0') + '-' + String(now.getDate()).padStart(2, '0')
      const weekdayName = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'][now.getDay()]

      const planBody = {
        idempotency_key: 'cf-flow-week-1',
        routines: [{ op: 'create', ref: 'full', name: 'Cloud Full Body', exercises: [
          { exercise: squatId, sets: 3, reps: 5, weight: 60 },
          { exercise: plankId, sets: 3, seconds: 30 }
        ] }],
        weekdays: { [weekdayName]: ['@full'] },
        on_existing: 'replace',
        expected_revision: startRev
      }
      const preview = await call('apply_week_plan', { ...planBody, dry_run: true })
      assert.equal(preview.saved, false)
      assert.equal(preview.dry_run, true)
      assert.equal(preview.would_save.routines[0].name, 'Cloud Full Body')
      const afterPreview = await s.request('GET', '/api/data', undefined, jar.admin)
      assert.equal(afterPreview.data.rev, startRev, 'preview must not mutate the profile')

      const applied = await call('apply_week_plan', planBody)
      assert.equal(applied.saved, true, JSON.stringify(applied))
      const routineId = applied.routines[0].id
      assert.match(routineId, /^mcp[0-9a-f]{12}$/)
      assert.equal(applied.changes[0].after[0], routineId)
      const replay = await call('apply_week_plan', planBody)
      assert.equal(replay.saved, false)
      assert.equal(replay.idempotent_replay, true)
      assert.equal(replay.revision, applied.revision, 'idempotent replay must not write again')
      const windowArgs = { start_date: '2026-12-21', timezone: 'America/Sao_Paulo' }
      const dated = { ...windowArgs, days: [{ date: windowArgs.start_date, pick: [routineId] }], idempotency_key: 'calendar-1', expected_revision: applied.revision }
      assert.equal((await call('apply_calendar_week', dated)).saved, true)
      assert.equal((await call('apply_calendar_week', dated)).idempotent_replay, true)
      assert.equal((await call('get_week_plan', windowArgs)).days[0].planned_by, 'override')

      const listed = await call('list_routines')
      const routine = listed.routines.find(r => r.id === routineId)
      assert.ok(routine)
      assert.equal(routine.name, 'Cloud Full Body')
      assert.deepEqual(routine.weekdays, [weekdayName])
      assert.equal(routine.completed_sessions, 0)
      const week = await call('get_week_plan')
      assert.equal(week.today_routine_id, routineId)

      // Partial session: only one of the routine's two exercises was actually done; sets are preserved.
      const logged = await call('log_workout', {
        date: iso,
        exercises: [{ exercise: squatId, sets: [{ reps: 5, weight: 60 }, { reps: 5, weight: 60, rir: 2 }] }]
      })
      assert.equal(logged.logged, true, JSON.stringify(logged))
      assert.deepEqual(logged.routine_ids, [routineId])
      assert.equal(logged.partial, true)
      assert.deepEqual(logged.missing_planned_exercise_ids, [plankId])
      assert.equal(logged.attendance.counted, true)
      assert.equal(logged.exercises[0].sets.length, 2)
      assert.equal(logged.exercises[0].sets[1].rir, 2)
      const workoutId = logged.workout_id
      const retry = await call('log_workout', {
        date: iso,
        exercises: [{ exercise: squatId, sets: [{ reps: 5, weight: 60 }, { reps: 5, weight: 60, rir: 2 }] }]
      })
      assert.equal(retry.logged, false)
      assert.equal(retry.duplicate, true)

      const history = await call('list_workouts', { routine_id: routineId })
      assert.equal(history.workouts.length, 1)
      assert.equal(history.workouts[0].id, workoutId)
      assert.equal(history.workouts[0].partial, true)
      assert.deepEqual(history.workouts[0].routine_ids, [routineId])
      const detail = await call('get_workout', { workout_id: workoutId })
      assert.equal(detail.routine_ids[0], routineId)
      assert.equal(detail.entries[0].sets[1].w, 60)
      assert.equal(detail.entries[0].sets[1].r, 5)
      const rawLogged = (await s.request('GET', '/api/data', undefined, jar.admin)).data.state.workouts.find(w => w.id === workoutId)
      assert.equal(rawLogged.entries[0].sets[1].rir, 2, 'actual RIR is preserved in the synced workout')

      // Safe correction path: preview first, then apply changes against the seen revision.
      const cur = await s.request('GET', '/api/data', undefined, jar.admin)
      const editedPreview = await call('update_workout', {
        workout_id: workoutId, date: iso, name: 'Cloud Full Body', note: 'corrected note',
        exercises: [{ exercise: squatId, sets: [{ reps: 6, weight: 62.5 }] }],
        expected_revision: cur.data.rev, dry_run: true
      })
      assert.equal(editedPreview.edited, false)
      assert.equal(editedPreview.dry_run, true)
      assert.equal(editedPreview.would_edit.name, 'Cloud Full Body')
      const stale = await call('update_workout', { workout_id: workoutId, note: 'stale', expected_revision: 1 })
      assert.equal(stale.edited, false)
      assert.equal(stale.conflict, true)
      const edited = await call('update_workout', {
        workout_id: workoutId, date: iso, name: 'Cloud Full Body', note: 'corrected note',
        exercises: [{ exercise: squatId, sets: [{ reps: 6, weight: 62.5 }] }],
        expected_revision: cur.data.rev
      })
      assert.equal(edited.edited, true, JSON.stringify(edited))
      assert.equal(edited.workout_id, workoutId)
      assert.equal(edited.exercises[0].sets[0].reps, 6)
      assert.equal(edited.exercises[0].sets[0].weight, 62.5)
      const corrected = await call('get_workout', { workout_id: workoutId })
      assert.equal(corrected.routine_name, 'Cloud Full Body')
      assert.equal(corrected.note, 'corrected note')
      assert.equal(corrected.entries[0].sets[0].r, 6)
      assert.equal(corrected.entries[0].sets[0].w, 62.5)
      assert.equal(corrected.entries[0].sets.length, 1)

      const attendance = await call('get_attendance', { from: iso, to: iso, routine_id: routineId })
      assert.equal(attendance.total_sessions, 1)
      assert.equal(attendance.associated_sessions, 1)
      assert.equal(attendance.partial_sessions, 1)
      assert.equal(attendance.full_sessions, 0)
      assert.equal(attendance.routines[0].completed_sessions, 1)

      const suggestionA = await call('suggest_progression', { routine_id: routineId, date: iso })
      const suggestionB = await call('suggest_progression', { routine_id: routineId, date: iso })
      assert.deepEqual(suggestionA, suggestionB)
      assert.equal(suggestionA.deterministic, true)
      assert.equal(suggestionA.progression_mandatory, false)
      assert.equal(suggestionA.exercises.length, 2)
      for (const ex of suggestionA.exercises) {
        assert.equal(ex.suggestion.optional, true)
        assert.ok(['hold', 'progress', 'maintain'].includes(ex.suggestion.action))
      }

      const final = await s.request('GET', '/api/data', undefined, jar.admin)
      assert.equal(final.data.state.workouts.length, startWorkouts + 1)
      assert.equal(final.data.state.workouts.filter(w => w.id === workoutId).length, 1)
    } finally {
      await client.close()
    }
  })

  await t.test('owner export/import roundtrip and permission check', async () => {
    assert.equal((await s.request('GET', '/api/admin/export', undefined, jar.bob)).status, 403)
    const exp = await s.request('GET', '/api/admin/export', undefined, jar.admin)
    assert.equal(exp.status, 200)
    assert.equal(exp.data.format, 'opengym-cloudflare-export')
    assert.ok(exp.data.auth.some(x => x.id.startsWith('user:')))
    assert.ok(exp.data.states.length >= 1)
    assert.ok(exp.data.media.length >= 1)
    const before = await s.request('GET', '/api/data', undefined, jar.admin)
    const changed = { ...before.data.state, unit: 'lb', routines: [] }
    assert.equal((await s.request('PUT', '/api/data', { state: changed, baseRev: before.data.rev }, jar.admin)).status, 200)
    assert.equal((await s.request('GET', '/api/data', undefined, jar.admin)).data.state.unit, 'lb')
    const imp = await s.request('POST', '/api/admin/import', exp.data, jar.admin)
    assert.equal(imp.status, 200, JSON.stringify(imp.data))
    const restored = await s.request('GET', '/api/data', undefined, jar.admin)
    assert.equal(restored.data.state.unit, 'kg')
    assert.ok(restored.data.state.routines.some(r => r.name === 'Ana push'))
  })
})
