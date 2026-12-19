import { describe, test, expect, beforeEach, vi } from 'vitest'
import { applyWeekPlanTool, applyCalendarWeekTool } from '../src/plan-tools.js'
import { _resetWriteWindow } from '../src/write-tools.js'
import { _seedStateForTests } from '../src/state.js'
import { buildDemoState } from '../../frontend/src/lib/demoSeed.js'
import { getWeekPlan, getAttendance, suggestProgression, listRoutines, listWorkouts } from '../src/tools.js'

function stub(doc) {
  const s = { doc: structuredClone(doc), rev: 5, puts: [], script: [] }
  const json = (status, body) => ({ ok: status < 300, status, json: async () => body })
  const fetchImpl = async (url, opts = {}) => {
    const path = new URL(url).pathname
    if (path === '/api/token/me') return json(200, { user: { id: 'test-uid', name: 'Test' }, token: { scopes: { workouts: 'apply', plans: 'apply', bodyweight: 'off', measurements: 'off', notes: 'off' } } })
    if (path === '/api/token/data' && opts.method === 'PUT') {
      const body = JSON.parse(opts.body)
      s.puts.push(body)
      const next = s.script.shift()
      if (next) return next(body, s)
      if (body.baseRev !== s.rev) return json(409, { error: 'conflict', rev: s.rev, state: s.doc })
      s.doc = body.state
      s.rev++
      return json(200, { ok: true, rev: s.rev, wid: 'w' + s.rev })
    }
    if (path === '/api/token/data') return json(200, { state: s.doc, rev: s.rev, wid: 'w' + s.rev })
    return json(404, { error: 'not found' })
  }
  return { s, env: { OPENGYM_URL: 'http://127.0.0.1:3000', OPENGYM_TOKEN: 'ogt_' + 'a'.repeat(43) }, fetchImpl }
}

const DOC = () => ({
  unit: 'kg', week: { 1: ['r1'] }, dayPlan: { '2026-12-14': 'r1' }, routines: [
    { id: 'r1', name: 'Push', ex: [{ id: '0025', sets: 3, reps: 5, mode: 'reps', weight: 60 }] }
  ], workouts: [], customEx: []
})

beforeEach(() => _resetWriteWindow())

describe('apply_week_plan', () => {
  test('dry_run previews creates and assignments without saving', async () => {
    const { s, env, fetchImpl } = stub(DOC())
    const r = await applyWeekPlanTool.handler({
      dry_run: true,
      routines: [{ op: 'create', ref: 'pull', name: 'Pull', exercises: [{ exercise: 'dumbbell curl', sets: 3, reps: 10 }] }],
      weekdays: { tuesday: ['r1'], thursday: ['@pull'] },
      on_existing: 'replace'
    }, { env, fetchImpl })
    expect(r).toMatchObject({ saved: false, dry_run: true })
    expect(r.would_save.routines[0]).toMatchObject({ operation: 'create', name: 'Pull', ref: 'pull' })
    expect(r.would_save.changes.map(c => c.weekday_name)).toEqual(['tuesday', 'thursday'])
    expect(r.would_save.changes[1].after_names).toEqual(['Pull'])
    expect(s.puts).toHaveLength(0)
    expect(s.doc.routines).toHaveLength(1)
    expect(s.doc.week[2]).toBeUndefined()
  })

  test('applies atomically with deterministic id from idempotency_key, then replays with no write', async () => {
    const { s, env, fetchImpl } = stub(DOC())
    const body = {
      idempotency_key: 'plan-2026-w1',
      routines: [{ op: 'create', ref: 'pull', name: 'Pull', exercises: [{ exercise: 'dumbbell curl', sets: 3, reps: 10 }] }],
      weekdays: { tuesday: ['@pull'], thursday: ['r1', '@pull'] },
      on_existing: 'replace',
      expected_revision: 5
    }
    const r = await applyWeekPlanTool.handler(body, { env, fetchImpl })
    expect(r.saved).toBe(true)
    expect(r.revision).toBe(6)
    expect(r.routines[0].operation).toBe('create')
    expect(r.routines[0].id).toMatch(/^mcp[0-9a-f]{12}$/)
    expect(s.puts).toHaveLength(1)
    expect(s.doc.week[2]).toEqual([r.routines[0].id])
    expect(s.doc.week[4]).toEqual(['r1', r.routines[0].id])
    expect(s.doc.dayPlan['2026-12-14']).toBe('r1')
    const firstId = r.routines[0].id

    const replay = await applyWeekPlanTool.handler(body, { env, fetchImpl })
    expect(replay).toMatchObject({ saved: false, unchanged: true, idempotent_replay: true, revision: 6 })
    expect(replay.routines[0].id).toBe(firstId)
    expect(s.puts).toHaveLength(1)

    const conflict = await applyWeekPlanTool.handler({ ...body, weekdays: { monday: ['r1'] } }, { env, fetchImpl })
    expect(conflict.saved).toBe(false)
    expect(conflict.problems[0].field).toBe('idempotency_key')
    expect(s.puts).toHaveLength(1)
  })

  test('existing weekday plans are explicitly rejected, merged or replaced', async () => {
    const { s, env, fetchImpl } = stub(DOC())
    const reject = await applyWeekPlanTool.handler({ weekdays: { monday: [] } }, { env, fetchImpl })
    expect(reject.saved).toBe(false)
    expect(reject.problems[0]).toMatchObject({ field: 'weekdays.monday', existing: ['r1'] })
    expect(s.puts).toHaveLength(0)

    const merge = await applyWeekPlanTool.handler({ weekdays: { tuesday: ['r1'], thursday: ['r1'] }, on_existing: 'merge' }, { env, fetchImpl })
    expect(merge.saved).toBe(true)
    expect(s.doc.week[2]).toEqual(['r1'])
    expect(s.doc.week[4]).toEqual(['r1'])

    const replace = await applyWeekPlanTool.handler({ weekdays: { monday: [] }, on_existing: 'replace' }, { env, fetchImpl })
    expect(replace.saved).toBe(true)
    expect(s.doc.week[1]).toBeUndefined()
    expect(replace.changes[0]).toMatchObject({ before: ['r1'], after: [], changed: true })
  })

  test('atomic validation: bad routine/ref/weekday leaves state untouched', async () => {
    const { s, env, fetchImpl } = stub(DOC())
    const before = JSON.stringify(s.doc)
    const bad = await applyWeekPlanTool.handler({
      routines: [{ op: 'create', ref: 'pull', name: 'Pull', exercises: [{ exercise: 'dumbbell curl' }] }],
      weekdays: { funday: ['@pull'], monday: ['r1', 'nope'] }
    }, { env, fetchImpl })
    expect(bad.saved).toBe(false)
    expect(bad.problems.map(p => p.field)).toEqual(expect.arrayContaining(['weekdays.funday', 'weekdays.monday']))
    expect(s.puts).toHaveLength(0)
    expect(JSON.stringify(s.doc)).toBe(before)
  })

  test('revision checks: stale expected_revision conflicts, no key retry merges a 409', async () => {
    const { s, env, fetchImpl } = stub(DOC())
    s.rev = 6
    const stale = await applyWeekPlanTool.handler({ weekdays: { tuesday: ['r1'] }, expected_revision: 5 }, { env, fetchImpl })
    expect(stale).toMatchObject({ saved: false, conflict: true, revision: 6 })
    expect(s.puts).toHaveLength(0)

    const { s: s2, env: env2, fetchImpl: fetch2 } = stub(DOC())
    s2.script.push((body, st) => {
      st.doc = { ...st.doc, routines: [...st.doc.routines, { id: 'r2', name: 'Phone routine', ex: [] }], week: { ...st.doc.week, 3: ['r2'] } }
      s2.rev = 6
      return { ok: false, status: 409, json: async () => ({ error: 'conflict', rev: 6, state: st.doc, wid: 'w6' }) }
    })
    const ok = await applyWeekPlanTool.handler({ weekdays: { tuesday: ['r1'] } }, { env: env2, fetchImpl: fetch2 })
    expect(ok.saved).toBe(true)
    expect(s2.puts).toHaveLength(2)
    expect(s2.doc.routines.map(r => r.id)).toEqual(['r1', 'r2'])
    expect(s2.doc.week[2]).toEqual(['r1'])
    expect(s2.doc.week[3]).toEqual(['r2'])
  })
})

describe('suggest_progression, attendance and association read-back', () => {
  test('suggest_progression is deterministic, optional and constrained by recovery', () => {
    const S = buildDemoState()
    S.unit = 'kg'
    // Recent heavy chest work today leaves a muscle fatigued for the recovery model.
    const routine = S.routines.find(r => (r.ex || []).some(e => e.id === '0025')) || S.routines[0]
    S.workouts.push({
      id: 'w-fresh', d: '2026-07-27', start: Date.now() - 3600000, end: Date.now() - 1800000, name: routine.name,
      routineIds: [routine.id], routineId: routine.id, entries: Array.from({ length: 6 }, () => ({
        id: '0025', sets: Array.from({ length: 6 }, () => ({ w: 80, r: 5, done: true }))
      })), prs: [], routineIds: [routine.id]
    })
    _seedStateForTests(S)
    const a = suggestProgression.handler({ routine_id: routine.id, date: '2026-07-27' })
    const b = suggestProgression.handler({ routine_id: routine.id, date: '2026-07-27' })
    expect(a).toEqual(b)
    expect(a).toMatchObject({ deterministic: true, progression_mandatory: false, routine_id: routine.id })
    expect(a.exercises.length).toBeGreaterThan(0)
    for (const ex of a.exercises) {
      expect(ex.suggestion.optional).toBe(true)
      expect(['hold', 'progress', 'maintain']).toContain(ex.suggestion.action)
      expect(typeof ex.recovery_constraints.fatigued).toBe('boolean')
    }
    expect(a.recovery.fatigued_states.every(x => x.state === 'fatigued')).toBe(true)
  })

  test('attendance counts only logged sessions and labels partial/fallback ones', () => {
    const S = {
      unit: 'kg', routines: [
        { id: 'r1', name: 'Push', ex: [{ id: '0025', sets: 3, reps: 5 }, { id: '0026', sets: 3, reps: 8 }] },
        { id: 'r2', name: 'Pull', ex: [{ id: '0027', sets: 3, reps: 8 }] }
      ], week: {}, dayPlan: {}, customEx: [],
      workouts: [
        { id: 'w1', d: '2026-12-01', routineIds: ['r1'], routineId: 'r1', entries: [{ id: '0025', sets: [{ w: 60, r: 5, done: true }] }, { id: '0026', sets: [{ w: 20, r: 8, done: true }] }] },
        { id: 'w2', d: '2026-12-02', routineIds: ['r1'], routineId: 'r1', entries: [{ id: '0025', sets: [{ w: 60, r: 5, done: true }] }] },
        { id: 'w3', d: '2026-12-03', routineIds: [], routineId: null, entries: [{ id: '0025', sets: [{ w: 60, r: 5, done: true }] }] }
      ]
    }
    _seedStateForTests(S)
    const all = getAttendance.handler({ from: '2026-12-01', to: '2026-12-03' })
    expect(all).toMatchObject({ total_sessions: 3, associated_sessions: 2, unassigned_sessions: 1, partial_sessions: 1, full_sessions: 1 })
    const push = all.routines.find(r => r.routine_id === 'r1')
    expect(push).toMatchObject({ completed_sessions: 2, partial_sessions: 1, full_sessions: 1, last_completed: '2026-12-02' })
    expect(all.routines.find(r => r.routine_id === 'r2').completed_sessions).toBe(0)
    const only = getAttendance.handler({ from: '2026-12-01', to: '2026-12-03', routine_id: 'r1' })
    expect(only.routines.map(r => r.routine_id)).toEqual(['r1'])
    expect(listRoutines.handler({}).routines.find(r => r.id === 'r1')).toMatchObject({ completed_sessions: 2, partial_sessions: 1, last_completed: '2026-12-02' })
    const hist = listWorkouts.handler({ from: '2026-12-01', to: '2026-12-03' })
    expect(hist.workouts.find(w => w.id === 'w2')).toMatchObject({ routine_ids: ['r1'], scheduled: true, partial: true, missing_planned_exercise_ids: ['0026'] })
  })
})

describe('apply_calendar_week', () => {
  const window = { start_date: '2026-12-21', timezone: 'America/Sao_Paulo' }
  const body = {
    ...window, expected_revision: 5, idempotency_key: 'dec-2026-week',
    days: [['r1'], ['bike'], ['r1'], 'rest', 'rest', 'rest', 'rest'].map((pick, i) => ({ date: '2026-12-' + (21 + i), pick }))
  }
  const apply = applyCalendarWeekTool.handler
  function fixture() {
    const doc = DOC()
    doc.routines.push({ id: 'bike', name: 'Cardio', ex: [] })
    doc.week[4] = ['bike']
    doc.workouts.push({ id: 'logged', d: '2026-12-14', routineId: 'r1', entries: [] })
    doc.dayPlan['2026-12-21'] = 'r1'
    doc.dayPlanIds = { '2026-12-21': ['r1', 'bike'], '2026-12-14': ['bike', 'r1'] }
    return stub(doc)
  }
  test('preview, apply, retry, read both weeks and clear without changing history', async () => {
    const ctx = fixture()
    const { s } = ctx
    const original = structuredClone(s.doc)
    _seedStateForTests(structuredClone(original))
    const attendance = getAttendance.handler({})
    const preview = await apply({ ...body, dry_run: true }, ctx)
    expect(preview.would_save.changes[0].before.override).toEqual(['r1', 'bike'])
    expect(s.puts).toHaveLength(0)
    const saved = await apply(body, ctx)
    expect(saved.changes).toEqual(preview.would_save.changes)
    expect((await apply(body, ctx)).idempotent_replay).toBe(true)
    expect((await apply({ ...body, days: body.days.slice(1) }, ctx)).problems[0].field).toBe('idempotency_key')
    expect(s.puts).toHaveLength(1)
    expect(s.doc).toMatchObject({ routines: original.routines, workouts: original.workouts, week: original.week })
    expect(s.doc.dayPlanIds).toEqual({ '2026-12-14': ['bike', 'r1'] })
    _seedStateForTests(structuredClone(s.doc))
    expect(getAttendance.handler({})).toEqual(attendance)
    const days = getWeekPlan.handler(window).days
    expect(days.map(d => d.routine_ids)).toEqual([['r1'], ['bike'], ['r1'], [], [], [], []])
    expect(days.slice(3).every(d => d.planned_by === 'rest_override')).toBe(true)
    expect(getWeekPlan.handler({ ...window, start_date: '2026-12-28' }).days.map(d => d.routine_ids))
      .toEqual([['r1'], [], [], ['bike'], [], [], []])
    const clear = await apply({ ...body, expected_revision: 6, idempotency_key: 'clear-thursday', days: [{ date: '2026-12-24', pick: 'clear' }] }, ctx)
    expect(clear.changes[0].after).toEqual({ override: null, routine_ids: ['bike'] })
    expect(s.doc.dayPlan['2026-12-24']).toBeUndefined()
  })

  test('invalid inputs, stale revisions and a concurrent save leave no partial edits', async () => {
    const ctx = fixture()
    const { s } = ctx
    const original = structuredClone(s.doc)
    for (const patch of [
      { timezone: 'Invalid/City' }, { start_date: '2026-02-30' }, { expected_revision: undefined },
      ...['2026-12-32', '2026-12-28', '2026-12-21', '2026-12-22'].map(date => ({
        days: [body.days[0], { date, pick: date.endsWith('22') ? ['missing'] : 'rest' }]
      }))
    ]) expect((await apply({ ...body, ...patch }, ctx)).problems).toBeTruthy()
    expect((await apply({ ...body, expected_revision: 4 }, ctx)).conflict).toBe(true)
    expect(s.puts).toHaveLength(0)
    s.script.push(() => ({ status: 409, ok: false, json: async () => ({ rev: 6, state: original }) }))
    expect((await apply(body, ctx)).conflict).toBe(true)
    expect(s.puts).toHaveLength(1)
    expect(s.doc).toEqual(original)
  })
})

test('São Paulo midnight boundary keeps today separate from the requested week and honors coach pins', async () => {
  vi.useFakeTimers()
  try {
    vi.setSystemTime(new Date('2026-12-22T01:00:00Z'))
    const doc = DOC()
    doc.dayPlan = {}
    doc.week = {}
    doc.queue = { ids: ['r1'], startsOn: '2026-12-21', since: Date.now() - 1000 }
    const ctx = stub(doc)
    const args = { timezone: 'America/Sao_Paulo', start_date: '2026-12-22' }
    const result = await applyCalendarWeekTool.handler({
      ...args, days: [{ date: args.start_date, pick: ['r1'] }], expected_revision: 5, idempotency_key: 'coach-pin'
    }, ctx)
    expect(result.saved).toBe(true)
    expect(ctx.s.doc.queue).toEqual(doc.queue)
    _seedStateForTests(ctx.s.doc)
    const plan = getWeekPlan.handler(args)
    expect(plan.today).toBe('2026-12-21')
    expect(plan.days[0].planned_by).toBe('pinned')
    expect(plan.today_routine_ids).toEqual([])
  } finally { vi.useRealTimers() }
})
