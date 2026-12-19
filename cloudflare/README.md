# Cloudflare files in this repository

This directory holds two separate things:

- `worker.js`, `wrangler.jsonc`, `build.sh`, `worker.test.mjs`: the existing opengym.ch
  failover Worker. It is not changed by the optional self-host port.
- `selfhost/`: the optional **self-hosted openGym on Cloudflare Workers + D1 + private R2**
  deployment target added for upstream openGym. See `selfhost/README.md` and
  `../docs/CLOUDFLARE.md`.

The self-host target keeps the upstream frontend, languages, state format, API shape,
progression engine, offline sync and Docker deployment. It is not the Chinese community fork
and does not include its UI or lifestyle features.
