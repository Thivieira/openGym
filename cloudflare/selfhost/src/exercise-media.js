// Workers Static Assets may answer a Range request with 200 + the whole file. Safari probes
// bytes=0-1 before playback, so answer byte ranges ourselves for catalogue clips.
// Adapted from linyuchao123/OpenGym cloudflare/src/exercise-media.js (AGPL-3.0-or-later).
export async function exerciseClip(request, assets) {
  const url = new URL(request.url)
  if (!/^\/exercise-media\/clip\/[\w.-]+\.(mp4|webm|mov)$/.test(url.pathname)) {
    return new Response(null, { status: 404 })
  }
  if (!['GET', 'HEAD'].includes(request.method)) {
    return new Response(null, { status: 405, headers: { Allow: 'GET, HEAD' } })
  }
  const range = request.method === 'GET' ? request.headers.get('range') : null
  const headers = new Headers(request.headers)
  headers.delete('range')
  headers.delete('if-range')
  if (range) headers.delete('if-none-match')
  const full = await assets.fetch(new Request(request, { headers }))
  if (/text\/html/i.test(full.headers.get('content-type') || '')) return new Response(null, { status: 404 })
  const outHeaders = new Headers(full.headers)
  outHeaders.set('Accept-Ranges', 'bytes')
  const ifRange = request.headers.get('if-range')
  const match = range && /^bytes=(\d*)-(\d*)$/.exec(range.trim())
  if (full.status !== 200 || !match || (!match[1] && !match[2]) || (ifRange && ifRange !== full.headers.get('etag'))) {
    return new Response(full.body, { status: full.status, headers: outHeaders })
  }
  const body = await full.arrayBuffer()
  const size = body.byteLength
  let start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]))
  let end = match[1] && match[2] ? Number(match[2]) : size - 1
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= size || end < start) {
    return new Response(null, { status: 416, headers: { 'Content-Range': 'bytes */' + size, 'Accept-Ranges': 'bytes' } })
  }
  end = Math.min(end, size - 1)
  outHeaders.delete('content-encoding')
  outHeaders.set('Content-Length', String(end - start + 1))
  outHeaders.set('Content-Range', 'bytes ' + start + '-' + end + '/' + size)
  return new Response(body.slice(start, end + 1), { status: 206, headers: outHeaders })
}
