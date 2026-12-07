# Deployment (v0.1)

**Nothing is deployed yet — by rule.** Deploying to paid infrastructure or publishing requires explicit user approval first.

When approved, the intended shape:

1. **Cloud backend** — any Node 20 host (VPS/container). `npm ci && npm start`, put TLS in front (Caddy/nginx), set `PORT`, and switch `MemoryStorage` → the Postgres implementation of `Storage` (schema: `docs/api/schema.sql`). No object storage is needed: file bytes never persist server-side.
2. **Windows client** — `npm run tauri build` → MSI/NSIS, code-signed.
3. **Android agent** — `./gradlew assembleRelease` → APK/AAB, Play or sideload.

Environment variables planned: `PORT`, `NEXUS_HMAC_SECRET` (account tokens), `DATABASE_URL`. Never commit secrets.
