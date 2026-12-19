#!/usr/bin/env node
// Local preflight for the optional Cloudflare target. Checks bindings, the 180 px media licence
// notice, and Workers static-asset limits. Placeholder deploy values only fail with --deploy.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('../', import.meta.url))
const REPO = path.resolve(ROOT, '../..')
const deploy = process.argv.includes('--deploy')
if (process.env.APP_MEDIA_DIR || process.env.VITE_CLIP_EXT === 'webp') {
  throw new Error('Workers builds must use the repository 180 px web exercise media (no APP_MEDIA_DIR/VITE_CLIP_EXT=webp)')
}
const text = fs.readFileSync(path.join(ROOT, 'wrangler.jsonc'), 'utf8')
  .split('\n').filter(line => !line.trim().startsWith('//')).join('\n')
const config = JSON.parse(text)
for (const key of ['durable_objects', 'queues', 'workflows', 'containers', 'ai', 'vectorize', 'browser']) {
  if (config[key]) throw new Error('optional free target refuses binding: ' + key)
}
if (config.d1_databases?.length !== 1 || config.r2_buckets?.length !== 1) throw new Error('expected one D1 and one R2 binding')
if (config.d1_databases[0].binding !== 'DB' || config.r2_buckets[0].binding !== 'MEDIA') throw new Error('binding names changed')
if (!config.assets?.run_worker_first?.includes('/api/*') || !config.assets?.run_worker_first?.includes('/mcp')) throw new Error('worker-first routes missing')
if (config.vars.MEDIA_UPLOADS !== '0' && !config.assets.run_worker_first.includes('/exercise-media/clip/*')) throw new Error('clip Range route missing')
const placeholderDb = config.d1_databases[0].database_id === '00000000-0000-0000-0000-000000000000'
const placeholderOrigin = /example\.com$/.test(String(config.vars.ORIGIN || '')) || /example\.com$/.test(String(config.vars.RP_ID || ''))
if (deploy && (placeholderDb || placeholderOrigin)) throw new Error('replace the placeholder D1 database_id and ORIGIN/RP_ID before deploying')
if (placeholderDb || placeholderOrigin) console.warn('preflight: placeholder D1/origin still present; fine for local dev, replace before deploy')

const dist = path.join(REPO, 'frontend/dist')
if (!fs.existsSync(path.join(dist, 'index.html'))) throw new Error('frontend/dist/index.html missing: run the frontend build first')
const mediaDir = path.join(dist, 'exercise-media')
if (!fs.existsSync(path.join(mediaDir, 'NOTICE.md'))) throw new Error('exercise-media/NOTICE.md missing: run scripts/catalogue/stage-media.mjs')
const notice = fs.readFileSync(path.join(mediaDir, 'NOTICE.md'), 'utf8')
const upstreamNotice = fs.readFileSync(path.join(REPO, 'catalogue/media/NOTICE.md'), 'utf8')
if (notice !== upstreamNotice) throw new Error('staged exercise media notice differs from catalogue/media/NOTICE.md')
if (!/Gym visual/i.test(notice)) throw new Error('Gym visual licence notice missing from staged media')
let mediaCount = 0
for (const [dir, ext] of [['still', '.webp'], ['clip', '.mp4']]) {
  const from = path.join(mediaDir, dir)
  if (!fs.existsSync(from)) throw new Error('missing exercise-media/' + dir)
  const names = fs.readdirSync(from).filter(n => n.endsWith(ext))
  if (!names.length) throw new Error('empty exercise-media/' + dir + '; only the 180 px catalogue may be staged')
  for (const name of names) {
    const file = path.join(from, name)
    const size = fs.statSync(file).size
    const fd = fs.openSync(file, 'r')
    const head = Buffer.alloc(12)
    try { fs.readSync(fd, head, 0, 12, 0) } finally { fs.closeSync(fd) }
    if (dir === 'clip' && (head.toString('ascii', 4, 8) !== 'ftyp' || size < 12)) throw new Error('invalid clip: ' + name)
    if (dir === 'still' && (head.toString('ascii', 0, 4) !== 'RIFF' || head.toString('ascii', 8, 12) !== 'WEBP')) throw new Error('invalid still: ' + name)
    if (size > 25 * 1024 * 1024) throw new Error('asset exceeds 25 MiB: ' + name)
    mediaCount++
  }
}
let files = 0
const walk = dir => {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() && !entry.isDirectory()) throw new Error('unexpected static asset type: ' + entry.name)
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) walk(full)
    else {
      files++
      if (fs.statSync(full).size > 25 * 1024 * 1024) throw new Error('static asset exceeds 25 MiB: ' + full)
    }
  }
}
walk(dist)
// Workers Free static-assets reference limit: 20,000 files (verify current limits in docs/CLOUDFLARE.md).
if (files > 20000) throw new Error('static asset count exceeds 20,000: ' + files)
const scriptSize = fs.existsSync(path.join(ROOT, '.wrangler/dry-run/worker.js')) ? fs.statSync(path.join(ROOT, '.wrangler/dry-run/worker.js')).size : null
console.log(`preflight OK: ${mediaCount} staged 180 px media files, ${files} static asset files${scriptSize ? ', worker ' + Math.round(scriptSize / 1024) + ' KiB uncompressed' : ''}`)
console.log('preflight: only 180 px catalogue media staged; keep R2 private and never stage larger files')
