// Environment settings for the optional Cloudflare deployment. Mirrors upstream env names so
// the same .env vocabulary carries over, with a conservative Worker memory default for uploads.
const ON = /^(1|true|yes|on)$/i
const OFF = /^(0|false|no|off)$/i
const MB = 1024 * 1024

export function settings(env, request) {
  const urlOrigin = new URL(request.url).origin
  const origin = String(env.ORIGIN || urlOrigin).replace(/\/+$/, '')
  const rpID = String(env.RP_ID || new URL(origin).hostname)
  const secure = /^https:/i.test(origin)
  const sessionDays = Math.max(1, +(env.SESSION_DAYS || 90) || 90)
  const adminUids = String(env.ADMIN_UIDS || '').split(',').map(s => s.trim()).filter(Boolean)
  const defaultLangRaw = String(env.DEFAULT_LANG || '').trim()
  const defaultLang = /^[A-Za-z]{2,3}([-_][A-Za-z0-9]{2,8})?$/.test(defaultLangRaw) ? defaultLangRaw : ''
  const limits = mediaLimits(env, !!env.MEDIA)
  return {
    origin, rpID, rpName: String(env.RP_NAME || 'openGym'), secure,
    inviteOnly: ON.test(String(env.INVITE_ONLY || '')),
    allowGuest: !OFF.test(String(env.ALLOW_GUEST || '')),
    passwordLogin: ON.test(String(env.PASSWORD_LOGIN || '')),
    firstUserAdmin: ON.test(String(env.FIRST_USER_ADMIN || '')),
    bootstrapCode: String(env.BOOTSTRAP_CODE || '').trim().toUpperCase(),
    adminUids, sessionDays, sameSite: /^strict$/i.test(String(env.SESSION_SAMESITE || '')) ? 'Strict' : 'Lax',
    defaultLang,
    adminDataView: ON.test(String(env.ADMIN_DATA_VIEW || '')),
    apiTokens: !OFF.test(String(env.API_TOKENS || '')),
    mcp: ON.test(String(env.MCP || '')),
    auditOn: !OFF.test(String(env.AUDIT_LOG || '')),
    auditDays: Math.max(0, +(env.AUDIT_DAYS || 90) || 0),
    auditMax: Math.max(0, +(env.AUDIT_MAX || 5000) || 0),
    auditIp: /^full$/i.test(String(env.AUDIT_IP || '')) ? 'full'
      : ON.test(String(env.AUDIT_IP || '')) ? 'net' : 'off',
    tokenReadsPerMin: Math.max(1, +(env.TOKEN_READS_PER_MIN || 120) || 120),
    tokenWritesPerHour: Math.max(1, +(env.TOKEN_WRITES_PER_HOUR || 60) || 60),
    media: limits
  }
}

export function mediaLimits(env, hasBinding) {
  const num = (key, def, min) => {
    const raw = env[key]
    if (raw == null || String(raw).trim() === '') return def
    const n = Number(raw)
    return Number.isFinite(n) && n >= min ? n : def
  }
  return {
    enabled: !OFF.test(String(env.MEDIA_UPLOADS || '').trim()) && hasBinding,
    quotaMB: num('MEDIA_QUOTA_MB', 200, 0),
    imageMB: num('MEDIA_IMAGE_MAX_MB', 2, 0.001),
    gifMB: num('MEDIA_GIF_MAX_MB', 8, 0.001),
    // Workers buffer a single PUT before hashing; 25 MiB is the Worker-safe default. Raise with
    // care on a paid plan (Workers request body limit is 100 MB, memory 128 MB).
    videoMB: num('MEDIA_VIDEO_MAX_MB', 25, 0.001),
    videoSec: num('MEDIA_VIDEO_MAX_SEC', 60, 1),
    audioMB: num('MEDIA_AUDIO_MAX_MB', 2, 0.001),
    gcGraceDays: num('MEDIA_GC_GRACE_DAYS', 14, 0),
    uploadsPerHour: Math.floor(num('MEDIA_UPLOADS_PER_HOUR', 600, 1)),
    maxUploadMB: Math.max(num('MEDIA_VIDEO_MAX_MB', 25, 0.001), num('MEDIA_GIF_MAX_MB', 8, 0.001), num('MEDIA_IMAGE_MAX_MB', 2, 0.001), num('MEDIA_AUDIO_MAX_MB', 2, 0.001))
  }
}

export const mediaConfig = l => ({
  imageMB: l.imageMB, gifMB: l.gifMB, videoMB: l.videoMB, videoSec: l.videoSec, audioMB: l.audioMB,
  quotaMB: l.quotaMB, workouts: true, days: true, sets: true, sounds: true, avatar: true, builtin: true
})

export const MB_BYTES = MB
