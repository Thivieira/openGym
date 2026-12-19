/* Routine/occurrence association for logged workouts: explicit routine ids, or the effective
   schedule for the session's date; a partial or fallback session keeps the association and only
   counts what was actually logged (no invented exercises or sets). */
import { effectiveRoutineIds } from '../../frontend/src/lib/history.ts'

// Which routine(s) a logged session belongs to: explicit ids when given, otherwise the profile's
// effective schedule for that date (and freestyle: true skips the schedule). Only existing routine
// ids are accepted; a session may be a partial or fallback version of the plan, never invented.
export function associationOf(S, p, date, today) {
  if (p.freestyle === true && (p.routine_id || (Array.isArray(p.routine_ids) && p.routine_ids.length))) {
    return { problems: [{ field: 'freestyle', problem: 'give explicit routine_id/routine_ids or freestyle: true, not both' }] }
  }
  let ids
  if (Array.isArray(p.routine_ids)) ids = p.routine_ids
  else if (p.routine_id) ids = [p.routine_id]
  else if (p.freestyle === true) ids = []
  else ids = effectiveRoutineIds({ ...S, week: S.week || {}, dayPlan: S.dayPlan || {}, routines: S.routines || [] }, date, today)
  const unique = [...new Set((ids || []).filter(x => typeof x === 'string' && x))]
  const unknown = unique.filter(id => !(S.routines || []).some(r => r && r.id === id))
  if (unknown.length) {
    return {
      problems: [{
        field: 'routine_ids', input: unknown, problem: 'no routine with this id; list_routines has the available ids',
        candidates: (S.routines || []).map(r => ({ id: r.id, name: r.name }))
      }]
    }
  }
  const routines = unique.map(id => (S.routines || []).find(r => r && r.id === id))
  const plannedIds = [...new Set(routines.flatMap(r => (r.ex || []).map(e => e && e.id).filter(Boolean)))]
  return { ids: unique, plannedIds }
}

export function associationSummary(S, w) {
  const ids = Array.isArray(w.routineIds) ? w.routineIds : (w.routineId ? [w.routineId] : [])
  const routines = ids.map(id => (S.routines || []).find(r => r && r.id === id)).filter(Boolean)
  const logged = new Set((w.entries || []).map(e => e.id))
  const planned = [...new Set(routines.flatMap(r => (r.ex || []).map(e => e && e.id).filter(Boolean)))]
  const missing = planned.filter(id => !logged.has(id))
  const partial = ids.length > 0 && missing.length > 0
  return {
    routine_ids: ids,
    routine_names: routines.map(r => r.name),
    scheduled: ids.length > 0,
    ...(ids.length ? {
      partial,
      planned_exercise_count: planned.length,
      logged_exercise_count: logged.size,
      ...(missing.length ? { missing_planned_exercise_ids: missing } : {}),
      attendance: { counted: true, routine_ids: ids, date: w.d, partial }
    } : { attendance: null })
  }
}
