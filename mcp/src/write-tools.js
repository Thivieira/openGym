/* The write tool. log_workout files a session the user describes ("dumbbell curls, 12 kg,
   12/12/10, last set to failure") into their history, through their own openGym server
   (api-client.js), as if it had been logged on the phone: every device shows it within the
   half minute they poll the revision.

   The language is the LLM's job and the arithmetic is the lib's (frontend/src/lib/log-workout.js):
   the client turns what was said into exercises and sets, and this builds, checks and files them.
   What the lib will not guess at — a name the library spells twice, an exercise the user has not
   made yet — comes back as `problems` with candidates, for the LLM to put to the user. */
import crypto from 'node:crypto'
import { z } from 'zod'
import { isoDate, entryView, withCustomsIndexed } from './tools.js'
import { localUid, invalidate } from './profile.js'
import { apiConfig, apiFetch, profilePaths } from './api-client.js'
import { buildLoggedWorkout, appendLoggedWorkout, findDuplicate, BODY_PARTS, LOG_LIMITS } from '../../frontend/src/lib/log-workout.ts'
import { friendlyDuration } from './labels.js'
import { toSpeed, speedUnitOf, KMH_PER_MPH } from '../../frontend/src/lib/speed.js'
import { stampWorkout } from '../../frontend/src/lib/sync-merge.ts'
import { rebuildPrHistory } from '../../frontend/src/lib/workout-date.ts'
import { associationOf, associationSummary } from './association.js'

const localIso = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0')
const hhmm = t => { const d = new Date(t); return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') }
// Two writers racing the same profile resolve in a round or two; past that something keeps
// writing, and the user is better told than retried at.
const MAX_ATTEMPTS = 3
// Saves per hour, per profile (one process may serve several over HTTP). Logging a week someone
// forgot is a handful; a client looping on the tool is not, and each save is a full profile write
// on the server that every device pulls. The server counts a scoped token's writes too.
export const WRITE_LIMIT = 20
const WINDOW_MS = 60 * 60000
const savesBy = new Map()
export const _resetWriteWindow = () => { savesBy.clear() }
/** This hour's saves for the profile `key` (a token's or the configured one). */
export function savesOf(key, now) {
  const list = (savesBy.get(key) || []).filter(t => now - t < WINDOW_MS)
  if (savesBy.size > 1000 && !savesBy.has(key)) savesBy.clear()
  savesBy.set(key, list)
  return list
}

function fail(code, message) {
  const err = new Error(message)
  err.code = code
  return err
}

// The tool's snake_case parameters as the lib's description.
const inputOf = p => ({
  date: p.date,
  start: p.start,
  durationMin: p.duration_min,
  name: p.name,
  note: p.note,
  unit: p.unit,
  speedUnit: p.speed_unit,
  exercises: (p.exercises || []).map(ex => ({
    exercise: ex.exercise,
    createCustom: ex.create_custom,
    bodyPart: ex.body_part,
    note: ex.note,
    sets: (ex.sets || []).map(s => ({ reps: s.reps, seconds: s.seconds, weight: s.weight, warmup: s.warmup, failure: s.failure, rir: s.rir, rpe: s.rpe, minutes: s.minutes, speed: s.speed, distance: s.distance, incline: s.incline })),
  })),
})

// What was (or would be) saved, read back the way get_workout reads a session, so the user can
// check it in the words the app uses ("12 × 12 kg", "1:00").
function viewOf(w, S, resolved, speedUnit = speedUnitOf(S)) {
  const withCustoms = { ...S, customEx: [...(S.customEx || []), ...resolved.customEx] }
  return {
    workout_id: w.id,
    date: w.d,
    start: hhmm(w.start),
    duration: w.end > w.start ? friendlyDuration(w.end - w.start) : null,
    name: w.name,
    unit: S.unit === 'lb' ? 'lb' : 'kg',
    volume: w.vol,
    ...(w.note ? { note: w.note } : {}),
    prs: (w.prs || []).map(id => resolved.resolved.find(r => r.id === id)?.name || id),
    exercises: w.entries.map(e => {
      const v = entryView(e, withCustoms, speedUnit)
      const r = resolved.resolved.find(x => x.id === e.id)
      return {
        id: e.id,
        name: v.name,
        ...(r?.input !== undefined && r.input !== v.name ? { you_said: r.input } : {}),
        ...(r?.created ? { new_custom_exercise: true } : {}),
        ...(r?.weightMeans ? { weight_means: r.weightMeans === 'each' ? 'per dumbbell' : 'both dumbbells together' } : {}),
        // The numbers spelled out next to the app's own label ("12×10 F": 12 kg, 10 reps, to
        // failure), so reading it back to the user cannot swap the weight and the reps.
        sets: e.sets.map((row, i) => row.min != null ? {
          // A cardio set: its minutes, the speed in the unit the call used (or the profile's), the
          // distance that follows, and the grade.
          label: v.sets[i].label,
          minutes: row.min,
          speed: Math.round(toSpeed(row.speed || 0, speedUnit) * 100) / 100, speed_unit: speedUnit,
          ...(speedUnit === 'mph' ? { distance_mi: Math.round((row.km ?? row.speed * row.min / 60) / KMH_PER_MPH * 100) / 100 } : { distance_km: Math.round((row.km ?? row.speed * row.min / 60) * 100) / 100 }),
          ...(row.incline ? { incline: row.incline } : {}),
          ...(row.rpe != null ? { rpe: row.rpe } : {}),
        } : ({
          label: v.sets[i].label,
          weight: Number(row.w) || 0,
          ...(row.sec != null ? { seconds: row.sec } : { reps: row.r }),
          ...(row.phase === 'warmup' ? { warmup: true } : {}),
          ...(row.failure ? { failure: true } : {}),
          ...(row.rir != null ? { rir: row.rir } : {}),
          ...(row.rpe != null ? { rpe: row.rpe } : {}),
        })),
        ...(e.note ? { note: e.note } : {}),
      }
    }),
  }
}

const setSchema = z.looseObject({
  reps: z.number().int().min(1).max(LOG_LIMITS.maxReps).optional().describe('Reps done. Give reps for a rep exercise, or seconds for a hold, never both in one exercise.'),
  seconds: z.number().min(1).max(LOG_LIMITS.maxSec).optional().describe('Seconds held, for a timed exercise (plank, hang, wall sit).'),
  weight: z.number().min(0).optional().describe('Load in `unit`. Omit or 0 for bodyweight. On an assistance machine it is the help (less is better). For dumbbells: as the profile logs that exercise (see weight_means in the reply).'),
  warmup: z.boolean().optional().describe('A warm-up set: kept out of volume, PRs and the next suggested weight.'),
  failure: z.boolean().optional().describe('Taken to failure.'),
  rir: z.number().min(0).max(10).optional().describe('Reps in reserve, if the user said it. Not with rpe.'),
  rpe: z.number().min(6).max(10).optional().describe('RPE, if the user said it. Not with rir. The only effort a cardio set takes.'),
  minutes: z.number().int().min(1).max(LOG_LIMITS.maxCardioMin).optional().describe('Cardio only (treadmill, bike, rower…): whole minutes of this interval. A cardio set is minutes plus speed or distance, never reps or weight.'),
  speed: z.number().min(0).optional().describe('Cardio: average speed in speed_unit. Omit when nobody said it.'),
  distance: z.number().positive().optional().describe('Cardio: distance covered, km (or miles with speed_unit mph), instead of the speed. Not with speed.'),
  incline: z.number().min(0).max(LOG_LIMITS.maxIncline).optional().describe('Cardio on foot (treadmill, stairs): grade in percent. Refused on a bike or rower.'),
})

export const logWorkout = {
  name: 'log_workout',
  description: [
    'Log a workout the user describes into their openGym history (it syncs to all their devices). Turn what they said into exercises and one entry per set:',
    '"curls, 12 kg, 12/12/10" is three sets of {reps, weight: 12}; "3 sets of 12, except the last was 10" is 12, 12, 10.',
    'Ask instead of assuming when the weight, the number of sets or the reps are unclear.',
    'Exercises are matched against the user\'s library by name or id. A common name resolves to the library\'s default variant ("shoulder press" is the barbell one): when the reply\'s `name` differs from `you_said` and the variant matters (dumbbell vs barbell, machine vs cable), confirm with the user, or pass an id. If a name matches several exercises, or none, nothing is saved and `problems` lists candidates: ask the user which one, then call again with its id.',
    'Only set create_custom for an exercise the user confirms is not in the library.',
    'Call with dry_run: true first when you had to interpret anything, show the user the preview, and log it once they agree.',
    'Cardio is minutes per set plus speed or distance and an optional incline: "20 min treadmill walk at 3.5 mph, incline 7" is {exercise: "treadmill", sets: [{minutes: 20, speed: 3.5, incline: 7}]} with speed_unit "mph".',
    'Calling again with the same description does not log it twice. Supersets are not supported here.',
  ].join(' '),
  schema: {
    date: isoDate().optional().describe('YYYY-MM-DD the session was done; defaults to today. Not in the future.'),
    start: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/, 'HH:MM, 24 h').optional().describe('Start time HH:MM, if the user said it. Without it a session logged today ends now; one in the past starts at 18:00.'),
    duration_min: z.number().min(1).max(LOG_LIMITS.maxDurationMin).optional().describe('How long the session took, in minutes, if known.'),
    name: z.string().max(80).optional().describe('A name for the session, e.g. "Arms" or "Push day". Defaults to "Workout".'),
    note: z.string().max(500).optional().describe('A note on the whole session.'),
    unit: z.enum(['kg', 'lb']).optional().describe('The unit the user gave weights in; defaults to the profile\'s. Converted when it differs.'),
    speed_unit: z.enum(['kmh', 'mph']).optional().describe('The unit cardio speeds (and distances: km or mi) are given in; defaults to the profile\'s.'),
    routine_id: z.string().min(1).optional().describe('The routine this session completed, when the user says which one (listed by list_routines). Defaults to the routine(s) scheduled for the date; a subset of its exercises is accepted as a partial session.'),
    routine_ids: z.array(z.string().min(1)).max(10).optional().describe('The routines planned on that date when several were combined (the app stores a list). Takes precedence over routine_id.'),
    freestyle: z.boolean().optional().describe('true records a freestyle session not tied to the scheduled routine. Omit to associate with the schedule for that date when one exists.'),
    exercises: z.array(z.looseObject({
      exercise: z.string().min(1).max(120).describe('Exercise name as the user said it ("dumbbell curl"), or an exercise id from search_exercises or an earlier answer.'),
      create_custom: z.boolean().optional().describe('Create this as the user\'s own exercise when the library has nothing matching. Only after the user confirms.'),
      body_part: z.enum(BODY_PARTS).optional().describe('Body part of a new custom exercise, when its name does not say.'),
      note: z.string().max(280).optional().describe('A note on this exercise today.'),
      sets: z.array(setSchema).min(1).max(LOG_LIMITS.maxSets),
    })).min(1).max(LOG_LIMITS.maxExercises),
    dry_run: z.boolean().optional().describe('Build and return the preview without saving anything.'),
    allow_duplicate: z.boolean().optional().describe('Log it even though the same sets are already logged that day (a genuine second session). Give it a different start or name too.'),
  },
  handler: async (params, { env = process.env, fetchImpl } = {}) => {
    const cfg = apiConfig(env)
    const opts = fetchImpl ? { fetchImpl } : {}
    // One clock for every attempt: a retry after a conflict files the same workout, not a later one.
    const now = Date.now()
    const paths = profilePaths(cfg)
    const saves = savesOf(crypto.createHash('sha256').update(cfg.token).digest('hex'), now)
    if (!params.dry_run && saves.length >= WRITE_LIMIT) {
      throw fail('ERATE', `log_workout already saved ${WRITE_LIMIT} workouts in the last hour, the most it takes in one go; nothing was saved. Wait a bit, or log the rest in the app.`)
    }
    const input = inputOf({ ...params, date: params.date || localIso(new Date(now)) })

    const me = await apiFetch(cfg, paths.me, opts)
    const uid = me.body?.user?.id
    // A guard that cannot read whose token this is refuses rather than steps aside.
    if (typeof uid !== 'string' || !uid) throw fail('EAPI', `the openGym server did not say which profile the token belongs to (GET ${paths.me}); nothing was saved`)
    const local = localUid()
    if (local && local !== uid) {
      // The ids go to the operator on stderr, not into the model's context (state.js ambiguousUid).
      console.error(`[opengym-mcp] OPENGYM_TOKEN is for profile ${uid}, this server reads ${local}`)
      throw fail('EPROFILE', 'OPENGYM_TOKEN belongs to another profile than the one this server reads: pair again from the right profile, or set OPENGYM_UID to match (the ids are on the server\'s stderr)')
    }

    let got = await apiFetch(cfg, paths.data, opts)
    // A description without a unit is in the profile's, as the profile was when first read: a
    // retry after another device switched kg ↔ lb reads the same numbers the same way.
    let unit = null, meanings = null, assoc = null
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const doc = got.body?.state
      if (!doc || typeof doc !== 'object') {
        throw fail('ENOSTATE', 'this profile has no synced data on the server yet: open openGym and sign in on a device once, then try again')
      }
      // The document exactly as the server sent it, plus the workout: anything else in the PUT —
      // a default filled in here — would be stamped as an edit made now and land on every device.
      const S = structuredClone(doc)
      unit = unit || (S.unit === 'lb' ? 'lb' : 'kg')
      // The profile's own exercises indexed for the build, as the app has them: a custom one-arm
      // dumbbell press counts one bell, a custom assisted machine folds towards less help.
      const built = withCustomsIndexed(S, () => buildLoggedWorkout(S, input, { now, unit, meanings }))
      if (built.problems) {
        return { logged: false, problems: built.problems, next: 'Nothing was saved. Settle these with the user (pick a candidate id, fix a set) and call again.' }
      }
      if (!assoc) {
        const today = localIso(new Date(now))
        assoc = associationOf(S, params, input.date, today)
        if (assoc.problems) {
          return { logged: false, problems: assoc.problems, next: 'Nothing was saved. Pick a routine id from list_routines, or pass freestyle: true, and call again.' }
        }
      }
      built.workout.routineIds = assoc.ids
      built.workout.routineId = assoc.ids[0] ?? null
      // What each dumbbell weight meant on the first read stays what it means on a retry.
      meanings = meanings || Object.fromEntries(built.workout.entries.map(e => [e.id, e.target?.dbLoad || 'as']))
      const su = params.speed_unit || speedUnitOf(S)
      if (params.dry_run) {
        // Filed into a throw-away copy, so the preview carries the PR badges the save will give
        // (they are decided against the history around it); a duplicate previews the description.
        const dup = findDuplicate(S, built.workout)
        const refused = dup && (dup.sameRequest || !params.allow_duplicate)
        let shown = built.workout, against = S
        if (!refused) {
          const copy = structuredClone(S)
          const tried = withCustomsIndexed({ customEx: [...(copy.customEx || []), ...built.customEx] }, () =>
            appendLoggedWorkout(copy, built, { now, allowDuplicate: params.allow_duplicate === true }))
          if (tried.added) { shown = tried.workout; against = copy }
        }
        return { logged: false, dry_run: true, would_log: viewOf(shown, against, built, su), ...associationSummary(S, shown), ...(refused ? { duplicate_of: dup.workout.id } : {}) }
      }
      const added = withCustomsIndexed({ customEx: [...(S.customEx || []), ...built.customEx] }, () =>
        appendLoggedWorkout(S, built, { now, allowDuplicate: params.allow_duplicate === true }))
      if (!added.added) {
        return { logged: false, duplicate: true, workout_id: added.workout.id, date: added.workout.d, message: 'This session is already in the history; nothing was added. If it really was a second session, call again with allow_duplicate: true and a different start or name.' }
      }
      const put = await apiFetch(cfg, paths.data, { ...opts, method: 'PUT', body: { state: S, baseRev: got.body.rev ?? 0, ...(typeof doc._wid === 'string' ? { baseWid: doc._wid } : {}) } })
      if (put.status !== 409) {
        invalidate()
        saves.push(now)
        // The operator's trail (stderr, as the profile guard's): which workout went in, for what
        // day and at which revision. Never the token, and nothing the model sees.
        const sets = added.workout.entries.reduce((n, e) => n + e.sets.length, 0)
        console.error(`[opengym-mcp] log_workout saved ${added.workout.id} for ${added.workout.d} (${added.workout.entries.length} exercises, ${sets} sets), rev ${put.body?.rev ?? '?'}`)
        return { logged: true, ...viewOf(added.workout, S, built, su), ...associationSummary(S, added.workout), revision: put.body?.rev ?? null }
      }
      // Another device wrote in between: the server sent its current document back with the 409,
      // so the workout is built again on top of that one. A 409 without one (a proxy's page) is
      // not something to build on.
      if (!put.body?.state || typeof put.body.state !== 'object' || typeof put.body.rev !== 'number') {
        throw fail('EAPI', 'the openGym server answered 409 without the current profile; nothing was saved')
      }
      got = { status: 200, body: { state: put.body.state, rev: put.body.rev } }
    }
    throw fail('ECONFLICT', `the profile kept changing on the server (${MAX_ATTEMPTS} attempts); nothing was saved, try again in a moment`)
  },
}


// A saved workout read back in the same shape log_workout answers, for edits that only touch
// metadata (no new exercise description to build/resolve).
function viewExisting(w, S, speedUnit = speedUnitOf(S)) {
  const resolved = { resolved: (w.entries || []).map(e => ({ id: e.id, input: undefined })), customEx: [] }
  return viewOf(w, S, resolved, speedUnit)
}

const normalizeWorkout = (S, w) => {
  const list = []
  let placed = false
  for (const x of S.workouts || []) {
    if (x && w && x.id === w.id) {
      if (!placed) { list.push(w); placed = true }
    } else list.push(x)
  }
  if (!placed) list.push(w)
  list.sort((a, b) => String(a?.d || '').localeCompare(String(b?.d || '')) || (Number(a?.start) || 0) - (Number(b?.start) || 0))
  return list
}

export const updateWorkout = {
  name: 'update_workout',
  description: [
    'Correct a workout already in the user\'s openGym history, identified by workout_id from list_workouts or get_workout. This edits actual logged data, never a routine or its plan.',
    'Pass only what changed: `name`, `note`, `date`, `start`, `duration_min`, the routine association (`routine_id` / `routine_ids`, or freestyle: true), or `exercises` (the same shape as log_workout) to replace the logged exercises/sets with the corrected actual values. Omitted fields stay as they are; omitted sets are not invented.',
    'Call with dry_run: true first, show the user the before/after preview, and save once they agree. Pass expected_revision from the document when the user confirmed against what they saw; if another device wrote since, nothing is saved and you get a conflict to read again.',
    'PR badges for the session\'s exercises are rebuilt; confirmed training weights and other sessions are left alone. For a mistaken duplicate, do not invent a delete here: keep the real session and log the corrected one.',
  ].join(' '),
  schema: {
    workout_id: z.string().min(1).describe('The session id from list_workouts / get_workout.'),
    name: logWorkout.schema.name,
    note: logWorkout.schema.note,
    date: logWorkout.schema.date,
    start: logWorkout.schema.start,
    duration_min: logWorkout.schema.duration_min,
    unit: logWorkout.schema.unit,
    speed_unit: logWorkout.schema.speed_unit,
    routine_id: logWorkout.schema.routine_id,
    routine_ids: logWorkout.schema.routine_ids,
    freestyle: logWorkout.schema.freestyle,
    exercises: logWorkout.schema.exercises.optional().describe('Corrected exercises and actual sets for this session (same shape as log_workout). Replaces the session\'s exercises; omit to keep them.'),
    expected_revision: z.number().int().min(0).optional().describe('The profile revision the user confirmed against (from list_workouts/get_workout/list_routines). If the profile moved, nothing is saved.'),
    dry_run: z.boolean().optional().describe('Build and return the corrected preview without saving.')
  },
  handler: async (params, { env = process.env, fetchImpl } = {}) => {
    const cfg = apiConfig(env)
    const opts = fetchImpl ? { fetchImpl } : {}
    const now = Date.now()
    const paths = profilePaths(cfg)
    const saves = savesOf(crypto.createHash('sha256').update(cfg.token).digest('hex'), now)
    if (!params.dry_run && saves.length >= WRITE_LIMIT) {
      throw fail('ERATE', `update_workout already saved ${WRITE_LIMIT} times in the last hour, the most this takes in one go; nothing was saved`)
    }
    const me = await apiFetch(cfg, paths.me, opts)
    const uid = me.body?.user?.id
    if (typeof uid !== 'string' || !uid) throw fail('EAPI', `the openGym server did not say which profile the token belongs to (GET ${paths.me}); nothing was saved`)
    const local = localUid()
    if (local && local !== uid) throw fail('EPROFILE', 'OPENGYM_TOKEN belongs to another profile than the one this server reads: nothing was saved')
    let got = await apiFetch(cfg, paths.data, opts)
    const today = localIso(new Date(now))
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      const doc = got.body?.state
      if (!doc || typeof doc !== 'object') {
        return { edited: false, problems: [{ field: 'state', problem: 'this profile has no synced data on the server yet' }] }
      }
      const rev = got.body?.rev ?? 0
      if (params.expected_revision != null && rev !== params.expected_revision) {
        return { edited: false, conflict: true, revision: rev, message: `The profile changed since revision ${params.expected_revision} (it is at ${rev} now). Nothing was saved: read the workout again (get_workout), show the user what it is now, and ask before trying again.` }
      }
      const S = structuredClone(doc)
      const old = (S.workouts || []).find(w => w && w.id === params.workout_id)
      if (!old) {
        return { edited: false, problems: [{ field: 'workout_id', input: params.workout_id, problem: 'no workout with this id; list_workouts has the available ids' }] }
      }
      const hasChange = ['name', 'note', 'date', 'start', 'duration_min', 'routine_id', 'routine_ids', 'freestyle', 'exercises'].some(k => params[k] !== undefined)
      if (!hasChange) return { edited: false, problems: [{ field: 'workout', problem: 'nothing to change: pass name, note, date, start, duration_min, routine association or exercises' }] }

      const date = params.date || old.d
      if (params.date !== undefined && params.date > today) {
        return { edited: false, problems: [{ field: 'date', problem: 'cannot be in the future' }] }
      }
      let ids = Array.isArray(old.routineIds) ? old.routineIds : (old.routineId ? [old.routineId] : [])
      const assocGiven = params.routine_id !== undefined || params.routine_ids !== undefined || params.freestyle !== undefined
      if (assocGiven) {
        const assoc = associationOf(S, params, date, today)
        if (assoc.problems) return { edited: false, problems: assoc.problems }
        ids = assoc.ids
      }

      let next
      let rebuilt = null
      const entriesChanged = params.exercises !== undefined
      if (entriesChanged) {
        const oldDuration = old.end > old.start ? Math.max(1, Math.round((old.end - old.start) / 60000)) : undefined
        const input = inputOf({
          date,
          start: params.start !== undefined ? params.start : (Number(old.start) > 0 ? hhmm(old.start) : undefined),
          duration_min: params.duration_min !== undefined ? params.duration_min : oldDuration,
          name: params.name !== undefined ? params.name : old.name,
          note: params.note !== undefined ? params.note : old.note,
          unit: params.unit,
          speed_unit: params.speed_unit,
          exercises: params.exercises
        })
        const built = withCustomsIndexed(S, () => buildLoggedWorkout(S, input, { now, unit: params.unit }))
        if (built.problems) return { edited: false, problems: built.problems, next: 'Nothing was saved. Settle these with the user and call again.' }
        rebuilt = built
        next = {
          ...old,
          ...built.workout,
          id: old.id,
          bw: old.bw ?? null,
          ...(old.tz ? { tz: old.tz } : {}),
          ...(old.gym ? { gym: old.gym } : {}),
          note: params.note !== undefined ? built.workout.note : old.note,
        }
        if (params.note !== undefined && !params.note) delete next.note
        next.routineIds = ids
        next.routineId = ids[0] ?? null
        const sameEntries = JSON.stringify((old.entries || []).map(e => [e.id, e.sets])) === JSON.stringify((next.entries || []).map(e => [e.id, e.sets]))
        if (sameEntries && old.d === next.d && old.start === next.start && old.end === next.end && (old.name || 'Workout') === (next.name || 'Workout') && (old.note || '') === (next.note || '') && JSON.stringify(ids) === JSON.stringify(Array.isArray(old.routineIds) ? old.routineIds : (old.routineId ? [old.routineId] : []))) {
          return { edited: false, unchanged: true, ...viewExisting(old, S), ...associationSummary(S, old), revision: rev }
        }
      } else {
        // Metadata / association-only edit. Validate date and timing like a logged session.
        const base = { ...old }
        if (params.name !== undefined) {
          const n = String(params.name || '').trim().slice(0, 80)
          if (!n) return { edited: false, problems: [{ field: 'name', problem: 'a workout needs a name' }] }
          base.name = n
        }
        if (params.note !== undefined) {
          const n = String(params.note || '').trim().slice(0, 500)
          if (n) base.note = n; else delete base.note
        }
        if (params.date !== undefined) {
          if (params.date > today) return { edited: false, problems: [{ field: 'date', problem: 'cannot be in the future' }] }
          base.d = params.date
        }
        const oldDuration = old.end > old.start ? Math.max(1, Math.round((old.end - old.start) / 60000)) : undefined
        const duration = params.duration_min !== undefined ? params.duration_min : oldDuration
        let startTime = params.start !== undefined ? params.start : (Number(old.start) > 0 ? hhmm(old.start) : undefined)
        if (params.date !== undefined || params.start !== undefined || params.duration_min !== undefined) {
          if (!startTime) startTime = '18:00'
          const startMs = new Date(`${base.d}T${startTime}:00`).getTime()
          if (!Number.isFinite(startMs)) return { edited: false, problems: [{ field: 'start', problem: 'HH:MM is needed when changing the time' }] }
          if (startMs > now) return { edited: false, problems: [{ field: 'start', problem: 'is later than now' }] }
          const dur = duration != null ? Math.max(1, Math.min(LOG_LIMITS.maxDurationMin, Math.round(duration))) : Math.max(1, Math.round((Number(old.end) - Number(old.start)) / 60000) || 1)
          const endMs = startMs + dur * 60000
          if (params.date !== undefined && params.date > today) return { edited: false, problems: [{ field: 'date', problem: 'cannot be in the future' }] }
          if (endMs > now) return { edited: false, problems: [{ field: 'duration_min', problem: 'the edited session would end later than now' }] }
          base.start = startMs
          base.end = endMs
        }
        base.routineIds = ids
        base.routineId = ids[0] ?? null
        const same = old.name === base.name && (old.note || '') === (base.note || '') && old.d === base.d
          && Number(old.start) === Number(base.start) && Number(old.end) === Number(base.end)
          && JSON.stringify(Array.isArray(old.routineIds) ? old.routineIds : (old.routineId ? [old.routineId] : [])) === JSON.stringify(ids)
        if (same) return { edited: false, unchanged: true, ...viewExisting(old, S), ...associationSummary(S, old), revision: rev }
        next = base
      }

      const stamped = stampWorkout(next, now)
      const touched = [...new Set([...(old.entries || []), ...(stamped.entries || [])].map(e => e.id).filter(Boolean))]
      S.workouts = normalizeWorkout(S, stamped)
      if (touched.length) S.workouts = rebuildPrHistory(S.workouts, touched, stamped)
      S._ts = Math.max(now, (Number(S._ts) || 0) + 1)

      const shown = viewOf(stamped, S, rebuilt || { resolved: (stamped.entries || []).map(e => ({ id: e.id, input: undefined })), customEx: [] }, speedUnitOf(S))
      if (params.dry_run) {
        return { edited: false, dry_run: true, would_edit: { ...shown, ...associationSummary(S, stamped) }, revision: rev }
      }
      const put = await apiFetch(cfg, paths.data, {
        ...opts, method: 'PUT',
        body: { state: S, baseRev: rev, ...(typeof got.body?.wid === 'string' ? { baseWid: got.body.wid } : typeof doc._wid === 'string' ? { baseWid: doc._wid } : {}) }
      })
      if (put.status !== 409) {
        invalidate()
        saves.push(now)
        console.error(`[opengym-mcp] update_workout saved ${stamped.id} for ${stamped.d}, rev ${put.body?.rev ?? '?'}`)
        return { edited: true, ...shown, ...associationSummary(S, stamped), revision: put.body?.rev ?? null }
      }
      if (params.expected_revision != null) {
        return { edited: false, conflict: true, revision: put.body?.rev ?? null, message: 'Another device saved in between. Nothing was saved: read the workout again and ask before trying again.' }
      }
      if (!put.body?.state || typeof put.body.state !== 'object' || typeof put.body.rev !== 'number') {
        throw fail('EAPI', 'the openGym server answered 409 without the current profile; nothing was saved')
      }
      got = { status: 200, body: { state: put.body.state, rev: put.body.rev, ...(put.body.wid ? { wid: put.body.wid } : {}) } }
    }
    throw fail('ECONFLICT', `the profile kept changing on the server (${MAX_ATTEMPTS} attempts); nothing was saved, try again in a moment`)
  }
}

export const WRITE_TOOLS = [logWorkout, updateWorkout]
