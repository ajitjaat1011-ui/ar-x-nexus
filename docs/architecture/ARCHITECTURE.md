# AR-X NEXUS — architecture (v0.1)

```
┌──────────────────────────┐          ┌──────────────────────────┐
│  NEXUS Client (Windows)  │          │  NEXUS Agent (Android)   │
│  Tauri 2 + React + TS    │          │  Kotlin foreground svc   │
│  WebRTC (recv screen)    │          │  MediaProjection (send)  │
│  Secure store: identity  │          │  Accessibility: input    │
└──────────┬───────────────┘          └──────────┬───────────────┘
           │  WSS: JSON envelope + binary frames │
           │  (auth, pairing, signaling, files)  │
┌──────────▼──────────────────────────────────────▼──────────────┐
│                 CLOUD BACKEND (Node 20 + TS)                   │
│  auth (HMAC tokens, signed-nonce device auth)                  │
│  device registry · pairing codes (8ch, single-use, TTL)        │
│  signaling relay · binary relay (opaque sealed boxes)          │
│  AI tool gate (confirm tokens) · rate limits · audit log        │
└────────────────────────────────────────────────────────────────┘
                          │
                  PostgreSQL (prod) / MemoryStorage (dev+tests)
                  accounts · devices · pair_codes · audit_log
```

## Planes

1. **Control plane** — JSON envelopes (`{v,id,type,ts,payload}`) over one WSS connection per device. Validated by the zod catalog in `packages/shared-protocol/src/messages.ts`. This plane never carries private content.
2. **Media plane** — WebRTC peer-to-peer for screen video (STUN only in v0.1; TURN deferred — see ROADMAP). MediaProjection consent on the phone is mandatory.
3. **Data plane** — file bytes as binary relay frames, each body an AES-256-GCM sealed box (`seal/open` in `e2e.ts`). Frames: `sessionId(8B) | seq(4B) | flags(2B) | reserved(2B)` with `FIN` and `E2E` flags. The server routes by `file.get`/`file.put`-registered transferId and can never decrypt.

## Identity & trust

- **Device identity** = ECDSA P-256 keypair. `deviceId = sha256(publicKeyPem)[0:32]`. Private key lives in Android Keystore (TEE/StrongBox) or the Tauri secure store — never in app files.
- **Enrollment**: server sends a per-connection random nonce; the device signs it. Stolen account tokens cannot enroll new devices.
- **Pairing**: laptop generates an 8-char code (5-min TTL, single-use) tied to its account; the claiming device must already have passed signed-nonce auth. Pairing binds both devices to the same account; all device↔device traffic is gated on `paired && !revoked`.
- **Session**: 24 h account tokens; revocation closes sockets (code 4001) and durably blocks re-auth.

## Key flows

**Pair → status → stream → input → file → revoke** are each covered by `services/cloud-backend/tests/integration.test.ts` (16 tests against the running server).

**Reconnect**: the agent retries WSS every 5 s with exponential backoff; WebRTC renegotiates via the same signaling messages; file transfers resume via `resumeFrom` + SHA-256 verification.

## Design rules carried from the brief

- No private file/recording/notification content stored on the server (schema has no content tables).
- No ADB ports, no debug bridges, no hidden channels.
- Every remotely visible action has a user-facing indicator (agent notification, MediaProjection dialog, sensor-active state) and a user-facing stop (revoke, service stop, system toggles).
