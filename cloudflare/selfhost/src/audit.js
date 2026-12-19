import { clientIp } from './http.js'
import { randomBytes } from './http.js'

export async function audit(repo, cfg, request, ev, f = {}) {
  if (!cfg.auditOn) return
  try {
    const rand = randomBytes(2)[0] | (randomBytes(1)[0] << 8)
    const id = Date.now() * 1000 + (rand % 1000)
    const rec = { id, ts: Date.now(), ev, ok: f.ok !== false }
    if (f.user) { rec.uid = f.user.id; rec.name = String(f.user.name || '').slice(0, 40) }
    else {
      if (f.uid) rec.uid = f.uid
      if (f.name) rec.name = String(f.name).slice(0, 40)
    }
    if (f.target) { rec.tgt = f.target.id; rec.tname = String(f.target.name || '').slice(0, 40) }
    if (f.msg) rec.msg = String(f.msg).slice(0, 120)
    if (f.act) rec.act = String(f.act).slice(0, 40)
    const ip = clientIp(request, cfg)
    if (ip) rec.ip = ip
    await repo.putDocument('audit', String(id), JSON.stringify(rec))
  } catch { /* audit must not break signing in or a write */ }
}

export async function listAudit(repo, cfg, { limit = 100, before = Infinity, cat = '' } = {}) {
  const { results } = await repo.db.prepare(
    'SELECT body FROM documents WHERE scope=? ORDER BY CAST(id AS INTEGER) DESC LIMIT 1000'
  ).bind('audit').all()
  let rows = []
  for (const r of results) {
    try {
      const row = JSON.parse(r.body)
      if (!row || !row.id || !row.ev) continue
      if (cfg.auditDays && row.ts < Date.now() - cfg.auditDays * 86400000) continue
      rows.push(row)
    } catch { /* torn row */ }
  }
  if (cfg.auditMax && rows.length > cfg.auditMax) rows = rows.slice(0, cfg.auditMax)
  const total = rows.length
  if (cat === 'fail') rows = rows.filter(r => r.ok === false)
  else if (cat) rows = rows.filter(r => String(r.ev).startsWith(cat + '.'))
  const page = rows.filter(r => Number(r.id) < Number(before)).slice(0, Math.max(1, Math.min(200, limit)))
  return {
    events: page,
    total,
    nextBefore: page.length === limit ? page[page.length - 1].id : null,
    enabled: cfg.auditOn,
    ip_mode: cfg.auditIp,
    retention: { max: cfg.auditMax, days: cfg.auditDays },
    now: Date.now()
  }
}

export async function clearAudit(repo) {
  await repo.db.prepare('DELETE FROM documents WHERE scope=?').bind('audit').run()
}
