import { describe, test, expect, beforeEach } from 'vitest'
import { logWorkout, updateWorkout, _resetWriteWindow } from '../src/write-tools.js'

const TOKEN = 'tok.secret-value'
const localIso = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0')
const today = () => localIso(new Date())

function stub(doc, { rev = 7, script = [] } = {}) {
  const s = { doc: structuredClone(doc), rev, puts: [], script }
  const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body })
  const fetchImpl = async (url, opts = {}) => {
    const path = new URL(url).pathname
    if (path === '/api/me') return json(200, { user: { id: 'u1', name: 'Test' } })
    if (path === '/api/data' && opts.method === 'PUT') {
      const body = JSON.parse(opts.body)
      s.puts.push(body)
      const next = s.script.shift()
      if (next) return next(json, s, body)
      if (body.baseRev !== s.rev) return json(409, { error: 'conflict', rev: s.rev, state: s.doc })
      s.doc = body.state
      s.rev++
      return json(200, { ok: true, rev: s.rev })
    }
    if (path === '/api/data') return json(200, { state: s.doc, rev: s.rev, ...(typeof s.doc?._wid === 'string' ? { wid: s.doc._wid } : {}) })
    return json(404, { error: 'not found' })
  }
  return { s, env: { OPENGYM_URL: 'http://127.0.0.1:3000', OPENGYM_TOKEN: TOKEN }, fetchImpl }
}

const CURL = { exercise: 'dumbbell curl', sets: [{ reps: 12, weight: 12 }, { reps: 10, weight: 12 }] }
const scheduleDoc = () => ({
  unit: 'kg', _wid: 'w-a', _ts: 1, restSec: 90, customEx: [], exWeights: {}, workouts: [],
  routines: [{ id: 'r1', name: 'Arms', ex: [{ id: '0294', sets: 3, reps: 12, mode: 'reps' }, { id: '0025', sets: 3, reps: 5, mode: 'reps' }] }],
  week: { [new Date().getDay()]: ['r1'] }, dayPlan: {}
})

beforeEach(() => _resetWriteWindow())

describe('log_workout scheduled routine association and partial sessions', () => {
  test('defaults to the effective scheduled routine, marks a subset partial, and counts attendance', async () => {
    const { s, env, fetchImpl } = stub(scheduleDoc())
    const r = await logWorkout.handler({ exercises: [CURL] }, { env, fetchImpl })
    expect(r.logged).toBe(true)
    expect(r).toMatchObject({ routine_ids: ['r1'], routine_names: ['Arms'], scheduled: true, partial: true })
    expect(r.missing_planned_exercise_ids).toEqual(['0025'])
    expect(r.attendance).toMatchObject({ counted: true, routine_ids: ['r1'], partial: true, date: today() })
    const saved = s.doc.workouts[0]
    expect(saved).toMatchObject({ routineIds: ['r1'], routineId: 'r1' })
    expect(saved.entries[0].id).toBe('0294')
    expect(saved.entries[0].sets).toHaveLength(2)
    expect(saved.entries[0].sets[1].r).toBe(10)
    expect(saved.entries[0].sets[1].w).toBe(12)
    // A retry of the same description is still a duplicate and writes nothing else.
    const again = await logWorkout.handler({ exercises: [CURL] }, { env, fetchImpl })
    expect(again).toMatchObject({ logged: false, duplicate: true })
    expect(s.puts).toHaveLength(1)
  })

  test('explicit routine_id works on a rest day; freestyle skips the schedule; unknown ids are refused', async () => {
    const doc = scheduleDoc()
    doc.week = {}
    const s1 = stub(doc)
    const explicit = await logWorkout.handler({ routine_id: 'r1', exercises: [{ exercise: 'squat', sets: [{ reps: 5, weight: 100 }] }] }, { env: s1.env, fetchImpl: s1.fetchImpl })
    expect(explicit).toMatchObject({ logged: true, routine_ids: ['r1'], partial: true })
    expect(s1.s.doc.workouts[0].routineIds).toEqual(['r1'])

    const s2 = stub(scheduleDoc())
    const free = await logWorkout.handler({ freestyle: true, exercises: [CURL] }, { env: s2.env, fetchImpl: s2.fetchImpl })
    expect(free).toMatchObject({ logged: true, scheduled: false, routine_ids: [], attendance: null })
    expect(s2.s.doc.workouts[0].routineIds).toEqual([])

    const s3 = stub(scheduleDoc())
    const bad = await logWorkout.handler({ routine_id: 'nope', exercises: [CURL] }, { env: s3.env, fetchImpl: s3.fetchImpl })
    expect(bad.logged).toBe(false)
    expect(bad.problems[0].candidates).toContainEqual({ id: 'r1', name: 'Arms' })
    expect(s3.s.puts).toHaveLength(0)
  })
})

describe('update_workout safe correction path', () => {
  const existingDoc = () => ({
    unit: 'kg', _wid: 'w-old', _ts: 100, restSec: 90, customEx: [], exWeights: {}, week: {}, dayPlan: {},
    routines: [{ id: 'r1', name: 'Push', ex: [{ id: '0025', sets: 3, reps: 5, mode: 'reps' }] }],
    workouts: [{
      id: 'w1', d: '2026-10-20', start: new Date('2026-10-20T18:00:00').getTime(), end: new Date('2026-10-20T18:30:00').getTime(),
      name: 'Workout', routineIds: [], routineId: null, entries: [{ id: '0025', sets: [{ w: 60, r: 5, done: true }] }], prs: [], vol: 300
    }]
  })

  test('metadata/association correction preview does not write; save stamps and keeps id/data', async () => {
    const { s, env, fetchImpl } = stub(existingDoc())
    const dry = await updateWorkout.handler({ workout_id: 'w1', name: 'Push corrected', note: 'fixed typo', routine_id: 'r1', expected_revision: 7, dry_run: true }, { env, fetchImpl })
    expect(dry).toMatchObject({ edited: false, dry_run: true, revision: 7 })
    expect(dry.would_edit).toMatchObject({ workout_id: 'w1', name: 'Push corrected', note: 'fixed typo', routine_ids: ['r1'], scheduled: true, partial: false })
    expect(s.puts).toHaveLength(0)

    const saved = await updateWorkout.handler({ workout_id: 'w1', name: 'Push corrected', note: 'fixed typo', routine_id: 'r1', expected_revision: 7 }, { env, fetchImpl })
    expect(saved).toMatchObject({ edited: true, revision: 8, workout_id: 'w1', routine_ids: ['r1'] })
    const w = s.doc.workouts[0]
    expect(w).toMatchObject({ id: 'w1', name: 'Push corrected', note: 'fixed typo', routineIds: ['r1'], routineId: 'r1' })
    expect(w._ts).toBeGreaterThan(0)
    expect(w.entries[0].sets[0]).toMatchObject({ w: 60, r: 5, done: true })

    const noop = await updateWorkout.handler({ workout_id: 'w1', name: 'Push corrected', note: 'fixed typo', routine_id: 'r1' }, { env, fetchImpl })
    expect(noop).toMatchObject({ edited: false, unchanged: true })
    expect(s.puts).toHaveLength(1)
  })

  test('correcting sets replaces actual data, keeps the id, and rebuilds PR badges', async () => {
    const { s, env, fetchImpl } = stub(existingDoc())
    const dry = await updateWorkout.handler({
      workout_id: 'w1', date: '2026-10-20', start: '18:00', duration_min: 30, name: 'Push',
      exercises: [{ exercise: 'squat', sets: [{ reps: 5, weight: 100 }, { reps: 5, weight: 100 }] }],
      dry_run: true
    }, { env, fetchImpl })
    expect(dry).toMatchObject({ edited: false, dry_run: true })
    expect(dry.would_edit.exercises[0].sets).toHaveLength(2)
    expect(s.puts).toHaveLength(0)

    const saved = await updateWorkout.handler({
      workout_id: 'w1', date: '2026-10-20', start: '18:00', duration_min: 30, name: 'Push',
      exercises: [{ exercise: 'squat', sets: [{ reps: 5, weight: 100 }, { reps: 5, weight: 100 }] }]
    }, { env, fetchImpl })
    expect(saved.edited).toBe(true)
    const w = s.doc.workouts[0]
    expect(w.id).toBe('w1')
    expect(w.entries).toHaveLength(1)
    const exId = w.entries[0].id
    expect(exId).toBeTruthy()
    expect(w.entries[0].sets.map(x => [x.w, x.r])).toEqual([[100, 5], [100, 5]])
    expect(w.name).toBe('Push')
    expect(w.prs).toContain(exId)
    expect(w.end - w.start).toBe(30 * 60000)
  })

  test('stale expected_revision conflicts without writing; unknown id or empty patch is refused', async () => {
    const { s, env, fetchImpl } = stub(existingDoc())
    s.rev = 9
    const stale = await updateWorkout.handler({ workout_id: 'w1', name: 'X', expected_revision: 7 }, { env, fetchImpl })
    expect(stale).toMatchObject({ edited: false, conflict: true, revision: 9 })
    expect(s.puts).toHaveLength(0)
    const missing = await updateWorkout.handler({ workout_id: 'nope', name: 'X' }, { env, fetchImpl })
    expect(missing.edited).toBe(false)
    expect(missing.problems[0].field).toBe('workout_id')
    const empty = await updateWorkout.handler({ workout_id: 'w1' }, { env, fetchImpl })
    expect(empty.problems[0].field).toBe('workout')
  })
})
