# Cloudflare self-host target notices

This directory is part of openGym, licensed under AGPL-3.0-or-later (see the repository
LICENSE and NOTICE.md). It is an optional deployment target; the original Node/Docker API
and the product UI remain the upstream implementation.

## Reference fork attribution

Parts of this target were informed by or adapted from the Cloudflare implementation in
linyuchao123/OpenGym (https://github.com/linyuchao123/OpenGym, AGPL-3.0-or-later), which is
itself a derivative of DuarteSantos8/openGym. The upstream license and author attributions
are preserved. Adapted ideas and code include:

- the D1 optimistic concurrency check (document_checks trigger) in src/repository.js and
  migrations/0001_initial.sql;
- private R2 storage, quota checks and media cleanup patterns in src/media.js;
- the WebCrypto PBKDF2 password approach in src/password.js (the fork also uses this to stay
  inside the Workers CPU budget);
- the exercise clip Range helper concept in src/exercise-media.js;
- the synthetic WebAuthn test helper in test/soft-passkey.mjs.

The Chinese UI, nutrition, AI, community and social features of that fork were not copied
and are not part of this target. See docs/CLOUDFLARE.md for the full compatibility matrix.

## Exercise media

The exercise stills and animations are licensed from Gym visual for openGym only and are
not AGPL. Only the 180 px files under catalogue/media may be staged for the web or a
self-hosted deployment. The staged directory must keep catalogue/media/NOTICE.md. User
uploads stored in private R2 are not exercise catalogue media and must remain private.
