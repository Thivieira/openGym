import { test } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawnSync } from 'node:child_process'
import { startServer, ROOT } from './helpers.mjs'
import { softPasskey } from './soft-passkey.mjs'
import * as M from '../../../api/test/media-samples.mjs'

const WRANGLER = path.join(ROOT, 'node_modules/wrangler/bin/wrangler.js')

test('Docker DATA_DIR migration: SQL seed, passkey login, chunked state and R2 manifest', async t => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opengym-docker-data-'))
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opengym-cf-migrate-'))
  t.after(() => { fs.rmSync(dataDir, { recursive: true, force: true }); fs.rmSync(outDir, { recursive: true, force: true }) })
  const key = softPasskey()
  const uid = 'u_migrate_1'
  const bigState = {
    unit: 'kg', restSec: 90,
    routines: [{ id: 'r1', name: 'Migrated push', ex: [], _ts: 1000 }],
    workouts: [{ id: 'w1', d: '2026-10-01', name: 'Migrated day' }],
    bodyweight: [], customEx: [], week: {},
    blob: 'm'.repeat(200 * 1024),
    _rev: 7, _wid: 'w-seed', _ts: 1000
  }
  fs.mkdirSync(path.join(dataDir, 'uploads', uid), { recursive: true })
  const jpeg = M.jpeg(2048)
  const hash = M.sha(jpeg)
  fs.writeFileSync(path.join(dataDir, 'uploads', uid, hash + '.jpg'), jpeg)
  fs.writeFileSync(path.join(dataDir, 'state-' + uid + '.json'), JSON.stringify(bigState))
  fs.writeFileSync(path.join(dataDir, 'db.json'), JSON.stringify({
    users: [
      { id: uid, name: 'Migrated Admin', created: '2026-10-01T00:00:00.000Z', admin: true, owner: true },
      { id: 'u_scrypt', name: 'Scrypt User', created: '2026-10-01T00:00:00.000Z', pw: { h: '$scrypt$v=1$ln=15,r=8,p=1$c2FsdA==$aGFzaA==', set: '2026-10-01T00:00:00.000Z' } }
    ],
    creds: [key.row(uid, { created: '2026-10-01T00:00:00.000Z', lastUsed: '2026-10-01T00:00:00.000Z' })],
    invites: [], subs: [{ userId: uid, endpoint: 'https://updates.push.services.mozilla.com/x', keys: { p256dh: 'x', auth: 'y' } }], deviceLinks: [], apiTokens: []
  }, null, 2))
  const sqlFile = path.join(outDir, 'migration.sql')
  const manifestFile = path.join(outDir, 'r2.json')
  const mig = spawnSync(process.execPath, [path.join(ROOT, 'scripts/migrate-data.mjs'), '--data', dataDir, '--out', sqlFile, '--r2-manifest', manifestFile], { encoding: 'utf8', timeout: 60000 })
  assert.equal(mig.status, 0, mig.stderr + mig.stdout)
  assert.match(mig.stderr, /scrypt password hashes/)
  assert.match(mig.stdout, /users=2 creds=1 .* states=1 media=1/)
  const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'))
  assert.equal(manifest.length, 1)
  assert.equal(manifest[0].key, 'media/' + uid + '/' + hash + '.jpg')
  assert.ok(fs.readFileSync(sqlFile, 'utf8').includes('INSERT INTO state_chunks'))

  const s = await startServer({
    vars: { MEDIA_QUOTA_MB: '1' },
    seed: async ({ configFile, persist, env }) => {
      const apply = spawnSync(process.execPath, [WRANGLER, '--config', configFile, 'd1', 'execute', 'DB', '--local', '--persist-to', persist, '--file', sqlFile], { env, encoding: 'utf8', timeout: 60000 })
      if (apply.status !== 0) throw new Error('seed SQL failed: ' + apply.stderr + apply.stdout)
      for (const item of manifest) {
        const put = spawnSync(process.execPath, [WRANGLER, '--config', configFile, 'r2', 'object', 'put', 'opengym-media/' + item.key, '--file', item.file, '--local', '--persist-to', persist, '--content-type', item.mime], { env, encoding: 'utf8', timeout: 60000 })
        if (put.status !== 0) throw new Error('seed R2 failed: ' + put.stderr + put.stdout)
      }
    }
  })
  t.after(() => s.close())
  const opt = await s.request('POST', '/api/login/options', {})
  assert.equal(opt.status, 200)
  const login = await s.request('POST', '/api/login/verify', {
    cid: opt.data.cid, credential: key.assertion(opt.data.options.challenge, { origin: s.origin })
  })
  assert.equal(login.status, 200, JSON.stringify(login.data))
  assert.equal(login.data.user.id, uid)
  assert.equal(login.data.user.admin, true)
  const cookie = login.cookie
  const data = await s.request('GET', '/api/data', undefined, cookie)
  assert.equal(data.status, 200)
  assert.equal(data.data.rev, 7)
  assert.equal(data.data.state._wid, 'w-seed')
  assert.equal(data.data.state.blob.length, 200 * 1024)
  assert.equal(data.data.state.routines[0].name, 'Migrated push')
  const put = await s.request('PUT', '/api/data', {
    state: { ...data.data.state, restSec: 120, _ts: 1200 }, baseRev: 7
  }, cookie)
  assert.equal(put.status, 200, JSON.stringify(put.data))
  assert.equal(put.data.rev, 8)
  const media = await fetch(s.origin + '/api/media/' + hash, { headers: { Cookie: cookie } })
  assert.equal(media.status, 200)
  assert.deepEqual(new Uint8Array(await media.arrayBuffer()), new Uint8Array(jpeg))
})
