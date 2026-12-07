# AR-X NEXUS — testing report (v0.1 milestone)

**Date:** 22 Nov 2026 · **Environment:** Linux sandbox, Node 20.20.2 · **Command:** `cd services/cloud-backend && npx vitest run --reporter=verbose`

## Result: 16/16 passed (real server, real WebSockets, real crypto)

```
 ✓ health endpoint responds
 ✓ registers an account and issues an HMAC token
 ✓ rejects duplicate registration and weak passwords
 ✓ login works and bad credentials fail
 ✓ token service rejects tampered/expired tokens
 ✓ creates a single-use pairing code and claims it from the phone
 ✓ rejects device auth with a forged signature
 ✓ laptop pairs and both devices see each other online
 ✓ routes WebRTC signaling phone -> laptop
 ✓ blocks signaling to unpaired/unknown devices
 ✓ relays a sealed file transfer end-to-end with sha256 integrity
 ✓ survives reconnect: re-auth picks the device back up
 ✓ AI operator: free tools dispatch, destructive tools require a confirm token
 ✓ rate limits abusive clients (429 on REST, error on WS)
 ✓ revoke kicks the device and blocks it from re-auth
 ✓ unit: envelope schema and nonce verification behave
```

The suite boots the actual `NexusServer` on a live port and drives it with real WebSocket clients and HTTP calls. The file-transfer test performs a genuine ECDSA/ECDH key agreement, streams a 64 KiB file in sealed chunks through the relay, reassembles, decrypts, and compares SHA-256 hashes — plus negative cases (tampered ciphertext → rejected; wrong recipient → rejected).

## Milestone acceptance (v0.1 definition of done)

| Milestone item | Status | Evidence |
|---|---|---|
| Pair securely | ✅ | pairing-code tests (single-use + TTL + forged-signature rejection) |
| Connect over the internet (no USB) | ✅ | WS/HTTP connectivity tests; internet = any WSS route to the backend |
| Mutual status | ✅ | `device.list.result` online flags; `device.status` events |
| Android screen to Windows (with permission) | 🟡 code complete | MediaProjection path in agent + WebRTC client code; end-to-end stream needs real Android hardware (not available in this environment) |
| Remote interaction where Android permits | 🟡 code complete | AccessibilityService input path; same hardware caveat |
| Secure file transfer | ✅ | relay test with SHA-256 integrity + AEAD tamper rejection |
| Reconnect after interruption | ✅ | reconnect test (device re-auths, signaling resumes) |
| Revocation | ✅ | revoke test (socket kicked, re-auth blocked, audit written) |

## Bugs found & fixed by this suite (worth listing)

1. Silent WS auth failures from a **challenge/handler race** — fixed by binding the message handler pre-handshake.
2. Unhandled zod rejection in the WS handler — wrapped with a proper `error` reply.
3. **Relay peer binding** dropped one-way transfers — fixed by pre-registering relay routes on `file.get`/`file.put`.
4. `open()` **threw** on tampered input instead of returning `null` — hardened.
5. Deterministic GCM nonces leaked chunk equality — replaced with random nonces.
6. Intent parser routed "delete yesterday's screenshots" to `find_files` — delete intent now takes precedence (destructive-first).

## Not tested here (requires hardware / other toolchains)

- Windows client build (needs Rust + MSVC + WebView2) — `npm run typecheck` passes; `tauri build` unverified.
- Android APK build (needs JDK 17 + Android SDK 35) — source complete, unverified.
- Real NAT traversal (STUN success depends on network).
- Performance/streaming quality beyond relay throughput sanity.
