import { spawn, spawnSync } from 'node:child_process'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const ROOT = fileURLToPath(new URL('../', import.meta.url))
export const REPO = path.resolve(ROOT, '../..')
const WRANGLER = path.join(ROOT, 'node_modules/wrangler/bin/wrangler.js')
const delay = ms => new Promise(r => setTimeout(r, ms))

async function getTestPort() {
  const server = net.createServer()
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address()
      server.close(error => error ? reject(error) : resolve(port))
    })
  })
}

export async function startServer({ vars = {}, seed } = {}) {
  const port = await getTestPort()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'opengym-cf-test-'))
  const assets = path.join(dir, 'assets')
  fs.mkdirSync(path.join(assets, 'exercise-media/clip'), { recursive: true })
  fs.writeFileSync(path.join(assets, 'index.html'), '<!doctype html><title>openGym Cloudflare test</title><div id="root"></div>')
  fs.writeFileSync(path.join(assets, 'exercise-media/clip/99999.mp4'), Buffer.from('0123456789abcdefghijklmnopqrstuvwxyz'))
  const origin = 'http://localhost:' + port
  const config = {
    name: 'opengym-cf-test',
    main: path.join(ROOT, 'src/worker.js'),
    compatibility_date: '2026-12-14',
    compatibility_flags: ['nodejs_compat'],
    workers_dev: true,
    assets: {
      directory: assets, binding: 'ASSETS', not_found_handling: 'single-page-application',
      run_worker_first: ['/api/*', '/mcp', '/mcp/*', '/.well-known/*', '/exercise-media/clip/*']
    },
    d1_databases: [{
      binding: 'DB', database_name: 'opengym', database_id: '00000000-0000-0000-0000-000000000000',
      migrations_dir: path.join(ROOT, 'migrations')
    }],
    r2_buckets: [{ binding: 'MEDIA', bucket_name: 'opengym-media' }],
    vars: {
      ORIGIN: origin, RP_ID: 'localhost', RP_NAME: 'openGym', INVITE_ONLY: '1', ALLOW_GUEST: '1',
      PASSWORD_LOGIN: '1', FIRST_USER_ADMIN: '1', API_TOKENS: '1', MCP: '1',
      BOOTSTRAP_CODE: 'LOCAL-QA-ONLY', SESSION_DAYS: '90',
      MEDIA_UPLOADS: '1', MEDIA_QUOTA_MB: '200', MEDIA_IMAGE_MAX_MB: '2', MEDIA_GIF_MAX_MB: '8',
      MEDIA_VIDEO_MAX_MB: '25', MEDIA_VIDEO_MAX_SEC: '60', MEDIA_AUDIO_MAX_MB: '2',
      MEDIA_GC_GRACE_DAYS: '14', MEDIA_UPLOADS_PER_HOUR: '600',
      AUDIT_LOG: '1', AUDIT_DAYS: '90', AUDIT_MAX: '5000',
      ...vars
    }
  }
  const configFile = path.join(dir, 'wrangler.json')
  fs.writeFileSync(configFile, JSON.stringify(config, null, 2))
  const env = { ...process.env, WRANGLER_SEND_METRICS: 'false', WRANGLER_HIDE_BANNER: 'true', CI: 'true' }
  const persist = path.join(dir, 'state')
  const migrate = spawnSync(process.execPath, [WRANGLER, '--config', configFile, 'd1', 'migrations', 'apply', 'DB', '--local', '--persist-to', persist], { cwd: ROOT, env, encoding: 'utf8', timeout: 60000 })
  if (migrate.status !== 0) {
    fs.rmSync(dir, { recursive: true, force: true })
    throw new Error('migrations failed: ' + (migrate.error || migrate.stderr + migrate.stdout))
  }
  try {
    await seed?.({ configFile, persist, env })
  } catch (error) {
    fs.rmSync(dir, { recursive: true, force: true })
    throw error
  }
  const child = spawn(process.execPath, [WRANGLER, '--config', configFile, 'dev', '--local', '--persist-to', persist, '--port', String(port), '--inspector-port', '0', '--show-interactive-dev-session=false'], {
    cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'], detached: true
  })
  let logs = ''
  child.stdout.on('data', b => { logs += b })
  child.stderr.on('data', b => { logs += b })
  let startupError
  child.once('error', error => { startupError = error })
  const exited = new Promise(resolve => child.once('close', resolve))
  const close = async () => {
    if (child.pid) {
      try { process.kill(-child.pid, 'SIGTERM') } catch (error) { if (error.code !== 'ESRCH') throw error }
      const closed = await Promise.race([exited.then(() => true), delay(1500).then(() => false)])
      if (!closed) {
        try { process.kill(-child.pid, 'SIGKILL') } catch (error) { if (error.code !== 'ESRCH') throw error }
        await exited
      }
    }
    fs.rmSync(dir, { recursive: true, force: true })
  }
  let ready = false
  for (let i = 0; i < 120 && !startupError && child.exitCode === null && child.signalCode === null; i++) {
    if (logs.includes('Ready on ' + origin)) {
      try {
        const response = await fetch(origin + '/api/health', { signal: AbortSignal.timeout(1000) })
        ready = response.ok && (await response.json()).hosting === 'cloudflare'
        if (ready) break
      } catch {}
    }
    await delay(250)
  }
  if (!ready) {
    await close()
    throw new Error('server did not start: ' + (startupError || logs.slice(-3000)))
  }
  const request = async (method, p, body, cookie = '', extraHeaders = {}) => {
    const raw = body instanceof Uint8Array || Buffer.isBuffer(body)
    const headers = new Headers({ Origin: origin })
    for (const [name, value] of Object.entries(extraHeaders)) {
      if (value === undefined) headers.delete(name)
      else headers.set(name, value)
    }
    if (cookie) headers.set('Cookie', cookie)
    const hasBody = body != null && method !== 'GET' && method !== 'HEAD'
    if (hasBody && !headers.has('Content-Type')) headers.set('Content-Type', raw ? 'image/jpeg' : 'application/json')
    const res = await fetch(origin + p, {
      method, headers, signal: AbortSignal.timeout(15000),
      ...(hasBody ? { body: raw ? body : (typeof body === 'string' ? body : JSON.stringify(body)) } : {})
    })
    const text = await res.text()
    let data
    try { data = JSON.parse(text) } catch { data = text }
    const setCookie = res.headers.getSetCookie ? res.headers.getSetCookie() : (res.headers.get('set-cookie') ? [res.headers.get('set-cookie')] : [])
    const cookieHeader = setCookie.map(c => c.split(';')[0]).filter(c => !c.endsWith('=')).join('; ')
    return { status: res.status, data, headers: res.headers, setCookie, cookie: cookieHeader, text }
  }
  return { origin, dir, configFile, persist, logs: () => logs, request, close, env, config }
}

export async function signupPasskey(s, name, code = '') {
  const { softPasskey } = await import('./soft-passkey.mjs')
  const key = softPasskey()
  const opt = await s.request('POST', '/api/register/options', { name, code })
  if (opt.status !== 200) throw new Error('register options failed: ' + JSON.stringify(opt.data))
  const r = await s.request('POST', '/api/register/verify', {
    cid: opt.data.cid,
    credential: key.attestation(opt.data.options.challenge, { origin: s.origin })
  })
  if (r.status !== 200) throw new Error('register verify failed: ' + JSON.stringify(r.data))
  return { ...r, key }
}
