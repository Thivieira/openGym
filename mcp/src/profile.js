/* Profile context shared by the stdio server, the HTTP container and the Cloudflare Worker.
   This file must stay free of node:fs so the Worker can import the MCP tools without a data
   directory. state.js registers the on-disk provider when it is loaded (stdio/HTTP/tests). */
import { AsyncLocalStorage } from 'node:async_hooks'
import { applyExerciseMerges } from '../../frontend/src/lib/exercise-merge.js'

const profileCtx = new AsyncLocalStorage()
let disk = null

/** state.js calls this once at load; the Worker never does. */
export function registerDiskProfile(impl) {
  disk = impl
}

/** Runs fn against profile: { state, user: { id, name }, api?: { base, token }, scopes? }. */
export function withProfile(profile, fn) {
  return profileCtx.run({ ...profile, state: profile.state ? shaped(profile.state) : null }, fn)
}

/** The profile of the request in hand, or null for the disk one. */
export const currentProfile = () => profileCtx.getStore() || null

/** The state object, or null for a fresh account that never signed in on a device. */
export function getState() {
  const p = currentProfile()
  if (p) return p.state
  return disk ? disk.getState() : null
}

/** The user record (id + name) of the profile in hand. */
export function getUser() {
  const p = currentProfile()
  if (p) return { id: p.user.id, name: p.user.name || 'Profile', created: p.user.created || null }
  return disk ? disk.getUser() : { id: '', name: 'Profile', created: null }
}

/** The profile id a write is for, or null when no profile is named. */
export function localUid() {
  const p = currentProfile()
  if (p) return p.user.id
  return disk ? disk.localUid() : null
}

/** Drop the cached state, so the next read sees a write just made. */
export function invalidate() {
  currentProfile()?.invalidate?.()
  disk?.invalidate?.()
}

/** A stored profile as the tools read it: the app's defaults under it, and exercises merged. */
export function shaped(stored) {
  const st = Object.assign({}, defaultsShape(), stored)
  try { applyExerciseMerges(st) } catch { /* the copy as stored, then */ }
  return st
}

export function defaultsShape() {
  return {
    unit: 'kg', restSec: 90, sound: true, lang: 'en',
    theme: 'dark', accent: 'lime', body: 'male', targetW: null,
    bodyweight: [], routines: [], week: {}, dayPlan: {},
    exWeights: {}, workouts: [], customEx: [], gifSize: 'full',
    reminder: { on: false, time: '08:00', tz: null }
  }
}
