/* Bulk weekly plan tool: create/update routines and assign them to weekdays in one previewed,
   atomic write. Built on the same routine-write rules and revision-checked writePlan as
   create_routine/update_routine; adds idempotency keys and explicit handling of existing days. */
import { calendarZone, calendarToday, isoDate } from './tools.js'
import { setDayPick, dayPick } from '../../frontend/src/lib/day-pick.ts'
import { queueOf, queueRemaining } from '../../frontend/src/lib/queue.ts'
import { effectiveRoutineIds } from '../../frontend/src/lib/history.ts'
import crypto from 'node:crypto'
import { z } from 'zod'
import { writePlan, createRoutineTool, updateRoutineTool } from './routine-tools.js'
import { createRoutine, updateRoutine, routineWeekdays, WEEKDAYS } from '../../frontend/src/lib/routine-write.ts'

const { dry_run: _cd, ...CREATE_FIELDS } = createRoutineTool.schema
const { dry_run: _ud, expected_revision: _ur, ...UPDATE_FIELDS } = updateRoutineTool.schema
const WEEKDAYS_KEYS = Object.fromEntries(WEEKDAYS.map((name, i) => [name, i]))

function weekdayIndex(key) {
  const raw = String(key ?? '').trim().toLowerCase()
  if (/^[0-6]$/.test(raw)) return Number(raw)
  return Object.hasOwn(WEEKDAYS_KEYS, raw) ? WEEKDAYS_KEYS[raw] : null
}

const routineCreate = z.object({
  op: z.literal('create'),
  id: z.string().min(1).max(80).optional().describe('Stable routine id; omit to let openGym generate one (with idempotency_key a deterministic id is used).'),
  ref: z.string().min(1).max(40).optional().describe('A local handle ("push") so weekdays in this same call can refer to it as "@push".'),
  ...CREATE_FIELDS
}).strict()

const routineUpdate = z.object({
  op: z.literal('update'),
  ...UPDATE_FIELDS
}).strict()

const routineOp = z.union([routineCreate, routineUpdate])

function weekOf(S) {
  const out = {}
  for (const [d, name] of WEEKDAYS.entries()) {
    const raw = S.week?.[d]
    const ids = [].concat(raw || []).filter(id => typeof id === 'string' && id)
    if (ids.length) out[name] = ids
  }
  return out
}

function namesOf(S, ids) {
  return (ids || []).map(id => (S.routines || []).find(r => r && r.id === id)?.name || null)
}

const routineView = (S, id) => {
  const r = (S.routines || []).find(x => x && x.id === id)
  if (!r) return null
  return {
    id: r.id, name: r.name, folder: r.folder || null,
    exercise_count: (r.ex || []).length, weekdays: routineWeekdays(S, r.id)
  }
}

const fingerprintOf = body => crypto.createHash('sha256').update(JSON.stringify({
  routines: body.routines || [], weekdays: body.weekdays || {}, on_existing: body.on_existing || 'reject'
})).digest('hex')

export const applyWeekPlanTool = {
  name: 'apply_week_plan',
  description: [
    'Preview or apply a whole weekly plan atomically: optionally create/update several routines (`routines`), then set weekday assignments (`weekdays` maps weekday names or 0-6 to routine ids; a new routine may be referenced as "@ref" from its same-call ref).',
    '`on_existing` says what to do when a targeted weekday already has a different routine plan: "reject" (default, returns problems and writes nothing), "merge" (unions the new routines in), or "replace" (sets the exact list for that weekday; [] makes it a rest day). Untargeted weekdays and per-date dayPlan overrides are left alone.',
    'Every routine id and weekday is validated before one revision-checked write; any problem leaves the profile unchanged. Pass `expected_revision` when the user confirmed against what they saw. Pass `idempotency_key` for a retryable operation: repeating it with the same body is a no-op replay, and a different body with the same key is refused.',
    'Call with dry_run: true first when creating or changing anything, show the differences and routine ids, then apply after the user agrees. Partial sessions are logged separately with log_workout; this tool never invents workouts.',
  ].join(' '),
  schema: {
    routines: z.array(routineOp).max(20).optional().describe('Routine creates and updates, applied in order in the same atomic write as the weekday assignments. Each create may carry ref/id; each update names routine_id.'),
    weekdays: z.record(z.string(), z.array(z.string().min(1)).max(10)).optional().describe('Weekday assignments: keys are Sunday..Saturday or 0-6, values are ordered routine id lists (may use "@ref" for a routine created in this call). [] clears the day when on_existing is "replace".'),
    on_existing: z.enum(['reject', 'merge', 'replace']).optional().describe('How to treat a weekday that already has a different plan. Default match: reject with problems; merge adds; replace sets the exact list.'),
    expected_revision: z.number().int().min(0).optional().describe('The profile revision the user confirmed against; if it changed, nothing is saved.'),
    idempotency_key: z.string().min(8).max(128).optional().describe('Client-chosen key: repeating the same request after a lost response returns the recorded result without another write; reusing it for a different request is refused.'),
    dry_run: z.boolean().optional().describe('Build and return the preview without saving anything.')
  },
  handler: async (p, { env = process.env, fetchImpl } = {}) => {
    const now = Date.now()
    const key = p.idempotency_key || null
    const fp = fingerprintOf(p)
    return writePlan({
      env, fetchImpl, dryRun: p.dry_run === true,
      change: (S, rev) => {
        const problems = []
        if (p.routines == null && p.weekdays == null) {
          return { problems: [{ field: 'weekdays', problem: 'nothing to apply: pass routines and/or weekdays' }] }
        }
        if (p.routines != null && !Array.isArray(p.routines)) problems.push({ field: 'routines', problem: 'must be a list of routine operations' })
        if (p.weekdays != null && (typeof p.weekdays !== 'object' || Array.isArray(p.weekdays))) problems.push({ field: 'weekdays', problem: 'must be an object mapping weekday to routine ids' })
        if (problems.length) return { problems }

        if (key && S.mcpOps && Object.hasOwn(S.mcpOps, key)) {
          const prev = S.mcpOps[key]
          if (!prev || prev.fp !== fp) return { problems: [{ field: 'idempotency_key', problem: 'this idempotency_key was already used for a different week-plan request; use a new key for a new change' }] }
          return { unchanged: true, replay: true, result: prev.result }
        }
        if (p.expected_revision != null && rev !== p.expected_revision) {
          return { conflict: true, message: `The profile changed since revision ${p.expected_revision} (it is at ${rev} now). Nothing was saved: read the plan again (list_routines/get_week_plan), show the user what it is now, and ask before trying again.` }
        }

        const beforeSig = JSON.stringify({ routines: S.routines || [], week: S.week || {} })
        const refs = new Map()
        const routineChanges = []
        for (const [i, op] of (p.routines || []).entries()) {
          const at = `routines[${i}]`
          if (!op || typeof op !== 'object') { problems.push({ field: at, problem: 'a routine operation' }); continue }
          if (op.op === 'create') {
            let id = op.id || null
            if (op.ref) {
              const ref = String(op.ref).trim()
              if (!ref) problems.push({ field: `${at}.ref`, problem: 'ref must not be empty' })
              else if (refs.has(ref)) problems.push({ field: `${at}.ref`, problem: `duplicate ref "@${ref}"` })
            }
            if (!id && key) id = 'mcp' + crypto.createHash('sha256').update(`${key}:${op.ref || op.name || i}`).digest('hex').slice(0, 12)
            if (id && (S.routines || []).some(r => r && r.id === id)) {
              problems.push({ field: `${at}.id`, problem: 'a routine with this id exists already; use op "update" or omit the id' })
              continue
            }
            const { op: _op, id: _id, ref, weekdays: _w, ...fields } = op
            if (_w != null) problems.push({ field: `${at}.weekdays`, problem: 'use the top-level weekdays map for assignments in apply_week_plan' })
            const r = createRoutine(S, fields, id ? { id } : {})
            if (r.problems) { for (const pr of r.problems) problems.push({ ...pr, field: `${at}.${pr.field}` }); continue }
            if (ref) refs.set(ref, r.routine.id)
            routineChanges.push({ operation: 'create', id: r.routine.id, name: r.routine.name, ref: ref || null })
          } else if (op.op === 'update') {
            const { op: _op, weekdays: _w, ...fields } = op
            if (typeof fields.routine_id === 'string' && fields.routine_id.startsWith('@')) {
              const ref = fields.routine_id.slice(1)
              if (!refs.has(ref)) { problems.push({ field: `${at}.routine_id`, problem: `unknown routine ref "@${ref}"` }); continue }
              fields.routine_id = refs.get(ref)
            }
            if (_w != null) problems.push({ field: `${at}.weekdays`, problem: 'use the top-level weekdays map for assignments in apply_week_plan' })
            const { routine_id: rid, ...patch } = fields
            if (!rid) { problems.push({ field: `${at}.routine_id`, problem: 'an update needs routine_id' }); continue }
            if (!Object.keys(patch).length) { problems.push({ field: at, problem: 'nothing to change on this routine' }); continue }
            const r = updateRoutine(S, rid, patch)
            if (r.problems) { for (const pr of r.problems) problems.push({ ...pr, field: `${at}.${pr.field}` }); continue }
            routineChanges.push({ operation: 'update', id: r.routine.id, name: r.routine.name })
          } else {
            problems.push({ field: at, problem: 'op must be "create" or "update" (delete routines with delete_routine after confirming)' })
          }
        }

        const changes = []
        if (p.weekdays != null) {
          const onExisting = p.on_existing || 'reject'
          const seenDays = new Set()
          for (const [rawKey, rawList] of Object.entries(p.weekdays)) {
            const d = weekdayIndex(rawKey)
            if (d == null) { problems.push({ field: `weekdays.${rawKey}`, problem: 'not a weekday; use Sunday..Saturday or 0-6' }); continue }
            if (seenDays.has(d)) { problems.push({ field: `weekdays.${rawKey}`, problem: 'this weekday is listed twice' }); continue }
            seenDays.add(d)
            if (!Array.isArray(rawList)) { problems.push({ field: `weekdays.${rawKey}`, problem: 'must be a list of routine ids' }); continue }
            const wanted = []
            for (const rawId of rawList) {
              let id = typeof rawId === 'string' ? rawId.trim() : ''
              if (id.startsWith('@')) {
                const ref = id.slice(1)
                if (!refs.has(ref)) { problems.push({ field: `weekdays.${rawKey}`, input: rawId, problem: `unknown routine ref "@${ref}"` }); continue }
                id = refs.get(ref)
              }
              if (!id) { problems.push({ field: `weekdays.${rawKey}`, input: rawId, problem: 'routine id must not be empty' }); continue }
              if (!(S.routines || []).some(r => r && r.id === id)) {
                problems.push({ field: `weekdays.${rawKey}`, input: id, problem: 'no routine with this id; list_routines has them' })
                continue
              }
              if (!wanted.includes(id)) wanted.push(id)
            }
            if (problems.length) continue
            const before = [].concat(S.week?.[d] || []).filter(id => typeof id === 'string' && id)
            let after
            if (onExisting === 'reject') {
              if (before.length && JSON.stringify(before) !== JSON.stringify(wanted)) {
                problems.push({
                  field: `weekdays.${rawKey}`, existing: before, existing_names: namesOf(S, before),
                  problem: 'this weekday already has a different routine plan; pass on_existing: "merge" or "replace" to change it'
                })
                continue
              }
              after = wanted
            } else if (onExisting === 'merge') {
              after = [...before]
              for (const id of wanted) if (!after.includes(id)) after.push(id)
            } else {
              after = wanted
            }
            const same = JSON.stringify(before) === JSON.stringify(after)
            if (!same) {
              S.week = { ...(S.week || {}) }
              if (after.length) S.week[d] = after
              else delete S.week[d]
            }
            changes.push({
              weekday: d, weekday_name: WEEKDAYS[d], before, before_names: namesOf(S, before),
              after: after.slice(), after_names: namesOf(S, after), changed: !same
            })
          }
        }
        if (problems.length) return { problems }
        const afterSig = JSON.stringify({ routines: S.routines || [], week: S.week || {} })
        if (beforeSig === afterSig) {
          return { unchanged: true, result: { routines: [], changes, week_plan: weekOf(S) } }
        }
        const result = {
          routines: routineChanges.map(c => ({ ...c, ...(routineView(S, c.id) || {}) })),
          changes,
          week_plan: weekOf(S)
        }
        if (key && !p.dry_run) {
          rememberPlan(S, key, fp, now, result)
        }
        return result
      },
      view: (S, out) => {
        if (out.replay) return { ...(out.result || {}), idempotent_replay: true }
        if (out.unchanged) return { ...(out.result || {}), unchanged: true }
        return {
          routines: out.routines || [],
          changes: out.changes || [],
          week_plan: out.week_plan || weekOf(S)
        }
      }
    })
  }
}

function rememberPlan(S, key, fp, now, result) {
  S.mcpOps = Object.assign(Object.create(null), S.mcpOps)
  const keys = Object.keys(S.mcpOps)
  if (keys.length >= 50) {
    keys.sort((a, b) => (Number(S.mcpOps[a]?.at) || 0) - (Number(S.mcpOps[b]?.at) || 0))
    for (const k of keys.slice(0, keys.length - 49)) delete S.mcpOps[k]
  }
  S.mcpOps[key] = { fp, at: now, result }
}

const calendarSchema = {
  start_date: isoDate().describe('First day of the seven-day window, e.g. 2026-12-21.'),
  timezone: calendarZone,
  days: z.array(z.object({
    date: isoDate(),
    pick: z.union([z.array(z.string().min(1)).min(1).max(10), z.enum(['rest', 'clear'])])
      .describe('Ordered existing routine IDs, "rest" to force rest, or "clear" to restore normal scheduling.')
  }).strict()).min(1).max(7),
  expected_revision: z.number().int().min(0).optional().describe('Required to save. Use the revision returned by the preview.'),
  idempotency_key: applyWeekPlanTool.schema.idempotency_key.unwrap(),
  dry_run: applyWeekPlanTool.schema.dry_run
}

export const applyCalendarWeekTool = {
  name: 'apply_calendar_week',
  description: 'Set one-time overrides only on listed dates. Coach pin rules still apply. Preview with {"start_date":"2026-12-21","timezone":"America/Sao_Paulo","days":[{"date":"2026-12-21","pick":["r1"]},{"date":"2026-12-22","pick":"rest"},{"date":"2026-12-23","pick":"clear"}],"dry_run":true,"idempotency_key":"dec21-v1"}. After confirmation send dry_run false and expected_revision from preview. Read back with get_week_plan using the same start_date and timezone.',
  schema: calendarSchema,
  handler: async (input, { env = process.env, fetchImpl } = {}) => {
    const parsed = z.object(calendarSchema).safeParse(input)
    if (!parsed.success) return { saved: false, problems: parsed.error.issues.map(i => ({ field: i.path.join('.'), problem: i.message })) }
    const { start_date, timezone, days, expected_revision, idempotency_key: key, dry_run } = parsed.data
    const fp = crypto.createHash('sha256').update(JSON.stringify({ start_date, timezone, days })).digest('hex')
    const today = calendarToday(timezone)
    return writePlan({
      env, fetchImpl, dryRun: dry_run === true,
      change(S, rev) {
        if (Object.hasOwn(S.mcpOps || {}, key)) {
          const prev = S.mcpOps[key]
          if (prev?.fp !== fp) return { problems: [{ field: 'idempotency_key', problem: 'Key already used for another request' }] }
          return { unchanged: true, result: { ...prev.result, idempotent_replay: true } }
        }
        if (!dry_run && expected_revision == null) return { problems: [{ field: 'expected_revision', problem: 'Preview first and supply its revision' }] }
        if (expected_revision != null && rev !== expected_revision) return { conflict: true, message: 'Profile changed. Preview again before saving.' }

        const routineIds = new Set((S.routines || []).map(r => r?.id))
        const seen = new Set()
        for (const { date, pick } of days) {
          const offset = Date.parse(date) - Date.parse(start_date)
          if (seen.has(date) || offset < 0 || offset >= 7 * 86400000)
            return { problems: [{ field: date, problem: 'Dates must be distinct and within the seven-day window' }] }
          seen.add(date)
          if (Array.isArray(pick) && (new Set(pick).size !== pick.length || pick.some(id => id === 'rest' || !routineIds.has(id))))
            return { problems: [{ field: date, problem: 'Use distinct existing routine IDs from list_routines' }] }
        }

        // Only completion is stable across the edit. Re-evaluate pins for both sides.
        const schedule = { week: {}, routines: [], workouts: [], ...S }
        const queue = queueOf(schedule)
        const on = queue && (today > queue.startsOn ? today : queue.startsOn)
        const remaining = on && seen.has(on) && !S.dayPlan?.[on] ? queueRemaining(schedule, today) : undefined
        const snapshot = date => ({
          override: S.dayPlan?.[date] === 'rest' ? 'rest' : S.dayPlan?.[date] ? dayPick(S, date) : null,
          routine_ids: effectiveRoutineIds(schedule, date, today, remaining)
        })
        const changes = days.map(({ date }) => ({ date, before: snapshot(date) }))
        for (const { date, pick } of days) {
          // setDayPick tidies its entire input. Limit that cleanup to this date.
          const draft = {}
          setDayPick(draft, date, pick === 'clear' ? null : pick)
          for (const field of ['dayPlan', 'dayPlanIds']) {
            if (draft[field]?.[date] != null) (S[field] ??= {})[date] = draft[field][date]
            else delete S[field]?.[date]
          }
        }
        schedule.dayPlan = S.dayPlan
        schedule.dayPlanIds = S.dayPlanIds
        for (const change of changes) change.after = snapshot(change.date)
        const result = { start_date, timezone, changes }
        if (!dry_run && changes.every(c => JSON.stringify(c.before.override) === JSON.stringify(c.after.override)))
          return { unchanged: true, result }
        if (!dry_run) rememberPlan(S, key, fp, Date.now(), result)
        return { what: 'calendar week', result }
      },
      view: (_, out) => out.result
    })
  }
}
