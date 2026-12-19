// Run with Node 26. No network or persistent database. Counts repository reads, not D1 chunks.
import assert from 'node:assert/strict'
import { handleMcp } from '../src/mcp.js'
import { tokenApiRoute } from '../src/sync.js'
import { createToken } from '../../../api/tokens.js'

const user = { id: 'fixture', name: 'Fixture' }
const { token, row } = createToken({ apiTokens: [] }, user, { scopes: { plans: 'apply', workouts: 'view' } })
const results = [user, row].map((v, i) => ({ id: (i ? 'token:' : 'user:') + v.id, body: JSON.stringify(v) }))
const start = new Date().toISOString().slice(0, 10)
const date = i => new Date(Date.parse(start) + i * 86400000).toISOString().slice(0, 10)
const routines = Array.from({ length: 100 }, (_, i) => ({ id: 'r' + i, name: 'Routine ' + i, ex: [] }))
const args = { start_date: start, timezone: 'UTC' }
const days = Array.from({ length: 7 }, (_, i) => ({ date: date(i), pick: i < 3 ? ['r' + i] : 'rest' }))
const median = a => a.sort((a, b) => a - b)[Math.floor(a.length / 2)].toFixed(2)
for (const size of [100, 1000, 10000]) {
  const state = JSON.stringify({
    _rev: 5, _wid: 'wid', routines, week: {}, dayPlan: {},
    queue: { ids: routines.slice(0, 5).map(r => r.id), startsOn: start, since: Date.parse(start) },
    workouts: Array.from({ length: size }, (_, i) => ({
      id: 'w' + i, d: date(-i - 1), routineId: 'r9', entries: [{ id: '0025', sets: [{ w: 60, r: 5, done: true }] }]
    }))
  })
  let auth, reads
  const repo = {
    db: { prepare: () => ({ all: () => { auth++; return { results } } }) },
    putDocument() {},
    readStateWithMeta() { reads++; return { state: JSON.parse(state) } }
  }
  const internal = (url, init) => {
    assert.equal(init.method, 'GET')
    return tokenApiRoute(repo, new Request(url, init), {}, 'GET ' + new URL(url).pathname, new URL(url))
  }
  for (const name of ['get_week_plan', 'apply_calendar_week']) {
    const input = name === 'get_week_plan' ? args : { ...args, days, dry_run: true, idempotency_key: 'bench-key' }
    const ms = [], cpu = []
    for (let i = 0; i < 15; i++) {
      auth = reads = 0
      const req = new Request('https://fixture.invalid/mcp', {
        method: 'POST', headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: input } })
      })
      const t = performance.now(), before = process.cpuUsage()
      const response = await (await handleMcp(repo, req, {}, { mcp: true }, internal)).json()
      const usage = process.cpuUsage(before)
      if (i >= 4) {
        ms.push(performance.now() - t)
        cpu.push((usage.user + usage.system) / 1000)
      }
      assert.ok(response.result && !response.result.isError, JSON.stringify(response.error || response.result?.content?.[0]?.text?.slice(0, 200)))
      const plan = JSON.parse(response.result.content[0].text)
      assert.equal(auth, 1, "one credential lookup per request")
      assert.equal(reads, 1, "one profile read per request")
      if (plan.days) assert.equal(plan.days[0].planned_by, "coach")
      else {
        assert.deepEqual(plan.would_save.changes[0].before.routine_ids, ["r0"])
        assert.deepEqual(plan.would_save.changes[1].after.routine_ids, ["r1"])
      }
      assert.equal((plan.days || plan.would_save.changes).length, 7)
    }
    console.log({ size, name, auth, reads, medianMs: median(ms), cpuMs: median(cpu) })
  }
}
