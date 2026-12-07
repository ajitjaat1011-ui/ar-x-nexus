# Tests

The v0.1 integration + security suite lives in `services/cloud-backend/tests/integration.test.ts` (run with `npm test` in that package) because it needs the server implementation and its dependencies co-located. It covers:

- **Integration:** register/login, pairing (single-use + TTL + forged signature), device list/status, WebRTC signaling routing, E2E file relay with SHA-256 integrity, reconnect, revocation.
- **Security:** token tamper/expiry rejection, unpaired-device blocking, confirm-token gate for destructive AI tools, rate limiting (HTTP 429 + WS throttle), audit-trail presence.

Performance testing (relay throughput, concurrent sessions) is planned for v0.2 — see ROADMAP.md.
