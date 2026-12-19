// Admin/permission routes compatible with the upstream dashboard, plus portable export/import.
import { HttpError, json, readBody, text, nowIso, randomBytes, hexOf } from './http.js'
import { audit, listAudit, clearAudit } from './audit.js'
import {
  createDeviceLink, dropDeviceLinks, recoveryLinkOf, RECOVERY_TTL_MS
} from '../../../api/device-link.js'
import { makeResetCode, hashResetCode, RESET_TTL_MS } from './password.js'
import { deleteUserMedia } from './media.js'

const record = x => !!x && typeof x === 'object' && !Array.isArray(x)
const records = v => (Array.isArray(v) ? v.filter(record) : [])

export async function handleAdmin(store, key, url, env) {
  const repo = store.repo
  const cfg = store.cfg
  const request = store.request
  const body = () => readBody(request)

  if (key === 'GET /api/admin/users') {
    const admin = store.requireAdmin()
    const view = !!cfg.adminDataView
    const users = []
    for (const u of store.db.users) {
      const { state } = await repo.readStateWithMeta(u.id).catch(() => ({ state: null, meta: null }))
      const workouts = records(state?.workouts)
      const last = workouts[workouts.length - 1]
      users.push({
        id: u.id, name: u.name, created: u.created || null,
        disabled: !!u.disabled, admin: store.isAdmin(u), owner: store.isOwner(u), invitedBy: u.invitedBy || null,
        workouts: workouts.length,
        ...(view ? { lastWorkout: last ? last.d : null } : {}),
        lastSync: Math.max(state?._ts || 0, u.lastPull || 0) || null,
        hasPush: false,
        live: null,
        ...(cfg.passwordLogin ? { password: !!u.pw, email: u.email || null } : {})
      })
    }
    if (view) await audit(repo, cfg, request, 'admin.data-view', { user: admin, msg: 'user list' })
    return json({ users, invite_only: cfg.inviteOnly, data_view: view, ...(cfg.passwordLogin ? { password_login: true } : {}), now: Date.now() })
  }

  if (key === 'GET /api/admin/user') {
    const admin = store.requireAdmin()
    const id = url.searchParams.get('id')
    const u = store.db.users.find(x => x.id === id)
    if (!u) return json({ error: 'no such user' }, 404)
    const { state, meta } = await repo.readStateWithMeta(u.id).catch(() => ({ state: null, meta: null }))
    const S = state || {}
    const base = {
      user: {
        id: u.id, name: u.name, created: u.created || null, disabled: !!u.disabled,
        admin: store.isAdmin(u), owner: store.isOwner(u), invitedBy: u.invitedBy || null,
        ...(cfg.passwordLogin ? {
          password: !!u.pw, email: u.email || null,
          resetUntil: u.pwReset?.exp > Date.now() ? u.pwReset.exp : null
        } : {}),
        recoveryUntil: recoveryLinkOf(store.db, u.id)?.exp || null
      },
      unit: S.unit || 'kg',
      lastSync: Math.max(S._ts || 0, u.lastPull || 0) || null,
      hasPush: false,
      bytes: Number(meta?.size) || 0,
      counts: {
        workouts: records(S.workouts).length, bodyweight: records(S.bodyweight).length,
        measurements: records(S.measurements).length, routines: records(S.routines).length
      },
      data_view: false
    }
    if (!cfg.adminDataView) return json(base)
    await audit(repo, cfg, request, 'admin.data-view', { user: admin, target: u })
    return json({
      ...base,
      data_view: true,
      routines: records(S.routines).map(r => ({ id: r.id, name: r.name, emoji: r.emoji, count: records(r.ex).length })),
      bodyweight: records(S.bodyweight),
      workouts: records(S.workouts).reverse().map(({ media, ...w }) => w)
    })
  }

  if (key === 'GET /api/admin/invites') {
    store.requireAdmin()
    const invites = store.db.invites.map(i => ({
      ...i, usedByName: i.usedBy ? (store.db.users.find(u => u.id === i.usedBy) || {}).name || null : null
    }))
    return json({ invites, invite_only: cfg.inviteOnly })
  }

  if (key === 'POST /api/admin/invites/new') {
    const admin = store.requireAdmin()
    const b = await body()
    let code
    do { code = hexOf(randomBytes(8)).toUpperCase() } while (store.db.invites.some(i => i.code === code))
    const invite = { code, note: text(b.note).slice(0, 60), createdBy: admin.id, created: nowIso() }
    store.db.invites.push(invite)
    await store.save()
    await audit(repo, cfg, request, 'admin.invite.create', { user: admin, msg: code })
    return json({ invite })
  }

  if (key === 'POST /api/admin/invites/revoke') {
    const admin = store.requireAdmin()
    const b = await body()
    const inv = store.db.invites.find(i => i.code === text(b.code).toUpperCase())
    if (!inv) return json({ error: 'no such code' }, 404)
    if (inv.usedBy) return json({ error: 'already used, cannot revoke' }, 400)
    store.db.invites = store.db.invites.filter(i => i.code !== inv.code)
    await store.save()
    await audit(repo, cfg, request, 'admin.invite.revoke', { user: admin, msg: inv.code })
    return json({ ok: true })
  }

  if (key === 'POST /api/admin/user/disable') {
    const admin = store.requireAdmin()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (store.isAdmin(u)) return json({ error: 'cannot disable an admin' }, 400)
    u.disabled = !!b.disabled
    if (u.disabled) {
      dropDeviceLinks(store.db, u.id)
      for (const [id, s] of [...store.ephemeral]) {
        if ((id.startsWith('session:') || id.startsWith('pair:')) && s.uid === u.id) store.ephemeral.delete(id)
      }
    }
    await store.save()
    await audit(repo, cfg, request, u.disabled ? 'admin.user.disable' : 'admin.user.enable', { user: admin, target: u })
    return json({ ok: true, id: u.id, disabled: u.disabled })
  }

  if (key === 'POST /api/admin/user/delete') {
    const admin = store.requireAdmin()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (u.id === admin.id) return json({ error: 'you cannot delete your own account' }, 400)
    if (store.isAdmin(u) && store.db.users.filter(x => store.isAdmin(x)).length <= 1) {
      return json({ error: 'cannot delete the last admin' }, 400)
    }
    if (store.isOwner(u)) return json({ error: 'the owner cannot be deleted; hand the role to another admin first' }, 400)
    if (store.isAdmin(u) && !store.isOwner(admin)) {
      await audit(repo, cfg, request, 'admin.denied', { ok: false, user: admin, target: u })
      return json({ error: 'only the owner can delete an admin' }, 403)
    }
    const name = u.name
    const uid = u.id
    store.removeAccount(uid)
    await store.save()
    await repo.deleteState(uid)
    await deleteUserMedia(repo, env.MEDIA, uid)
    await audit(repo, cfg, request, 'admin.user.delete', { user: admin, msg: name })
    return json({ ok: true, id: uid })
  }

  if (key === 'POST /api/admin/user/role') {
    const owner = store.requireOwner()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (u.id === owner.id) return json({ error: 'the owner stays an admin' }, 400)
    if (typeof b.admin !== 'boolean') return json({ error: 'admin must be true or false' }, 400)
    if (cfg.adminUids.includes(u.id)) return json({ error: 'this admin is set in ADMIN_UIDS on the server' }, 400)
    if (b.admin && u.disabled) return json({ error: 'enable the account first' }, 400)
    if (b.admin) u.admin = true
    else { delete u.admin; delete u.owner }
    await store.save()
    await audit(repo, cfg, request, b.admin ? 'admin.role.grant' : 'admin.role.revoke', { user: owner, target: u })
    return json({ ok: true, id: u.id, admin: store.isAdmin(u) })
  }

  if (key === 'POST /api/admin/owner') {
    const owner = store.requireOwner()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (u.id === owner.id) return json({ error: 'you already are the owner' }, 400)
    if (!store.isAdmin(u) || u.disabled) return json({ error: 'make them an admin first' }, 400)
    for (const x of store.db.users) delete x.owner
    u.owner = true
    await store.save()
    await audit(repo, cfg, request, 'admin.owner.transfer', { user: owner, target: u })
    return json({ ok: true, id: u.id })
  }

  if (key === 'POST /api/admin/user/recovery') {
    const admin = store.requireAdmin()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (u.id === admin.id) return json({ error: 'you are signed in: add a passkey in Settings instead', code: 'self' }, 400)
    if (store.isOwner(u)) return json({ error: 'the owner recovers with the server command (recover.js)', code: 'owner' }, 403)
    if (store.isAdmin(u) && !store.isOwner(admin)) {
      await audit(repo, cfg, request, 'admin.denied', { ok: false, user: admin, target: u, msg: 'recovery' })
      return json({ error: 'only the owner can make a recovery code for an admin' }, 403)
    }
    if (u.disabled) return json({ error: 'enable the account first', code: 'disabled' }, 400)
    u.sv = (u.sv || 0) + 1
    store.dropSessionsOf(u.id)
    const { code, link } = createDeviceLink(store.db, u.id, Date.now(), RECOVERY_TTL_MS, { kind: 'recovery', by: admin.id })
    await store.save()
    await audit(repo, cfg, request, 'admin.recovery.create', { user: admin, target: u })
    return json({ ok: true, name: u.name, code, expires: link.exp })
  }

  if (key === 'POST /api/admin/user/password-reset') {
    const admin = store.requireAdmin()
    const b = await body()
    const u = store.db.users.find(x => x.id === b.id)
    if (!u) return json({ error: 'no such user' }, 404)
    if (store.isAdmin(u)) return json({ error: 'an admin sets their own password in Settings' }, 400)
    if (store.nameTaken(u.name, u.id)) return json({ error: 'another profile already signs in with this name', code: 'name-taken' }, 409)
    const code = makeResetCode()
    delete u.pw
    u.pwReset = { h: hashResetCode(code), exp: Date.now() + RESET_TTL_MS, by: admin.id }
    u.sv = (u.sv || 0) + 1
    store.dropSessionsOf(u.id)
    await store.save()
    await audit(repo, cfg, request, 'admin.password.reset', { user: admin, target: u })
    return json({ ok: true, name: u.name, code, expires: u.pwReset.exp })
  }

  if (key === 'GET /api/admin/audit') {
    store.requireAdmin()
    const q = url.searchParams
    return json(await listAudit(repo, cfg, {
      limit: Math.max(1, Math.min(200, +q.get('limit') || 100)),
      before: +q.get('before') || Infinity,
      cat: q.get('cat') || ''
    }))
  }

  if (key === 'POST /api/admin/audit/clear') {
    const admin = store.requireOwner()
    await clearAudit(repo)
    await audit(repo, cfg, request, 'admin.audit.clear', { user: admin })
    return json({ ok: true })
  }

  if (key === 'GET /api/admin/export') {
    store.requireOwner()
    const { results: authRows } = await repo.db.prepare(
      "SELECT id,body FROM documents WHERE scope='auth' ORDER BY id"
    ).all()
    const auth = authRows
      .filter(r => !/^(session|challenge|pair):/.test(r.id))
      .map(r => ({ id: r.id, body: r.body }))
    const { results: stateRows } = await repo.db.prepare('SELECT uid FROM states ORDER BY uid').all()
    const states = []
    for (const row of stateRows) {
      const { state, rev, wid } = await repo.readStateWithMeta(row.uid)
      if (state) states.push({ uid: row.uid, body: JSON.stringify(state), rev, wid })
    }
    const { results: media } = await repo.db.prepare(
      'SELECT owner,hash,mime,ext,size,r2_key,created FROM media ORDER BY owner,hash'
    ).all()
    return json({
      format: 'opengym-cloudflare-export', version: 1, exportedAt: nowIso(),
      auth, states, media: media.map(m => ({ ...m }))
    })
  }

  if (key === 'POST /api/admin/import') {
    const owner = store.requireOwner()
    const b = await body()
    if (b.format !== 'opengym-cloudflare-export' || b.version !== 1) {
      return json({ error: 'unsupported export format', code: 'bad-format' }, 400)
    }
    const auth = Array.isArray(b.auth) ? b.auth : []
    const states = Array.isArray(b.states) ? b.states : []
    const media = Array.isArray(b.media) ? b.media : []
    if (auth.length > 5000 || states.length > 5000 || media.length > 50000) {
      return json({ error: 'import too large', code: 'too-large' }, 413)
    }
    let authCount = 0
    for (const row of auth) {
      if (!row || typeof row.id !== 'string' || typeof row.body !== 'string') continue
      if (!/^(user|credential|invite|link|token|sub|oauthClient):/.test(row.id)) continue
      await repo.putDocument('auth', row.id, row.body)
      authCount++
    }
    let stateCount = 0
    for (const row of states) {
      if (!row || typeof row.uid !== 'string' || typeof row.body !== 'string') continue
      let state
      try { state = JSON.parse(row.body) } catch { continue }
      if (!state || typeof state !== 'object' || Array.isArray(state)) continue
      const meta = await repo.stateMeta(row.uid)
      await repo.writeStateAtomic(row.uid, { exists: !!meta, rev: meta?.rev || 0, wid: meta?.wid || null }, state).catch(async e => {
        if (!e?.conflict && e?.status !== 409) throw e
        const latest = await repo.stateMeta(row.uid)
        await repo.writeStateAtomic(row.uid, { exists: !!latest, rev: latest?.rev || 0, wid: latest?.wid || null }, state)
      })
      stateCount++
    }
    let mediaCount = 0
    for (const row of media) {
      if (!row || typeof row.owner !== 'string' || typeof row.hash !== 'string' || typeof row.r2_key !== 'string') continue
      await repo.db.prepare(
        'INSERT INTO media(owner,hash,mime,ext,size,r2_key,created) VALUES(?,?,?,?,?,?,?) ON CONFLICT(owner,hash) DO UPDATE SET mime=excluded.mime,ext=excluded.ext,size=excluded.size,r2_key=excluded.r2_key,created=excluded.created'
      ).bind(row.owner, row.hash, String(row.mime || 'application/octet-stream'), String(row.ext || 'bin'), Number(row.size) || 0, row.r2_key, Number(row.created) || Date.now()).run()
      mediaCount++
    }
    await audit(repo, cfg, request, 'admin.import', { user: owner, msg: authCount + ' auth, ' + stateCount + ' states, ' + mediaCount + ' media' })
    return json({ ok: true, auth: authCount, states: stateCount, media: mediaCount })
  }

  return null
}
