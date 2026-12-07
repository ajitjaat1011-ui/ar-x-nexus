# AR-X NEXUS — roadmap

## v0.1 (current — milestone)

- [x] Shared protocol: envelope + message catalog + binary frames + E2E crypto
- [x] Cloud backend: auth (HMAC + signed-nonce device identity), pairing, device registry, signaling relay, sealed binary relay, revocation, audit log, rate limiting
- [x] AI operator gate: rule-based intents, whitelist tools, confirm tokens
- [x] 16 integration tests passing (real server)
- [x] Windows client source (Tauri 2 + React, 9 sections)
- [x] Android agent source (foreground service, MediaProjection, Accessibility input, files, hw, notifications, tools)
- [x] Docs: research, architecture, security, API, DB schema, testing report

## v0.1.1 — build verification

- [ ] Compile Windows client on a Windows machine (`npm run tauri build`) — fix any compile drift
- [ ] Compile Android agent (JDK 17 + SDK 35) and run the pair → stream → input → file flow on hardware
- [ ] Replace MemoryStorage with PostgreSQL in a staging environment (schema.sql ready)

## v0.2 — hardening

- [ ] Per-transfer ephemeral ECDH keys (forward secrecy per transfer)
- [ ] TURN server support for restrictive NATs (media)
- [ ] Account 2FA (TOTP)
- [ ] Windows identity via OS Credential Manager
- [ ] Notification body redaction rules (per-app field filters)
- [ ] Camera/mic/gps full streaming paths (photo capture + location fixes first; live camera later)

## v0.3 — intelligence

- [ ] Pluggable LLM intent backend behind the same `parseIntent` interface (server-side, with the same confirm-token gate)
- [ ] Natural-language file queries ("the invoice from last week")
- [ ] Cross-device command history + undo for destructive actions

## Later / undecided

- [ ] Native virtual drive (SMB/WebDAV mount) — **only after** file browsing/transfer is proven stable on hardware; until then the UI says "file browser + transfer", never "virtual drive"
- [ ] Multi-account households / roles
- [ ] Linux/macOS client (Tauri makes this mostly free — needs testing)

## Deployment

- [ ] Deploy backend (requires **explicit user approval** — nothing deployed yet)
- [ ] Publish apps (same rule)
