# AR-X NEXUS — security design (v0.1)

Security is a product feature, not a footnote. This document maps every requirement in the project brief to a concrete mechanism, and lists honest gaps.

## Requirement → mechanism

| Requirement | Mechanism | Where |
|---|---|---|
| Secure pairing | 8-char single-use codes, TTL 60–900 s (default 300), Crockford-ish alphabet (no ambiguous glyphs), bound to account, invalid/used/expired → rejected + audited | `server.ts` `pair.*` handlers, `newPairCode()` |
| Strong authentication | Account: scrypt password hashes. Devices: ECDSA P-256 signature over a per-connection random nonce — account token alone can never enroll or operate a device | `auth.device`, `verifyNonce` |
| Session expiry | Account tokens expire after 24 h; `TokenService.verify` enforces `exp` | `TokenService` |
| E2E encryption | File/relay payloads: ECDH P-256 → HKDF-SHA256 → AES-256-GCM (nonce‖tag‖ct). Relay forwards opaque bytes; tampering → open() returns null | `packages/shared-protocol/src/e2e.ts`, relay test |
| Revocable access | `device.revoke` sets durable `revoked` flag, closes live sockets (4001), blocks re-auth (`auth.error: device_revoked`), requires re-pairing | `kickDevice`, gate test |
| Device approval | Devices appear in the account's registry only after paired-code claim; the laptop UI lists all devices with revoke buttons | `device.list`, client UI |
| Audit logs | append-only store: account.register/login, device.auth (+bad-signature attempts), pair.create/ok/invalid, device.revoke, ai.tool_dispatch/confirm_denied | `audit()`, `GET /api/audit` |
| Rate limiting | Token buckets per IP: 20 auth actions (0.5/s refill), 240 general req/msg (8/s) → HTTP 429 / WS `error: rate_limited` | `RateLimiter`, tests |
| No ADB exposure | No ADB, no `adb tcpip`, no debug ports anywhere in the codebase. Android control runs through MediaProjection + AccessibilityService with system dialogs | agent manifest + code |
| No stealth access | Foreground service + persistent notification ("AR-X NEXUS Agent" always visible). Screen share requires the system MediaProjection dialog every session. Remote input requires the AccessibilityService be enabled in system settings AND an active approved session. User can stop the service, disable the accessibility toggle, or revoke from the laptop at any time | `NexusAgentService`, `RemoteInputService` |
| AI confirmation | Destructive tools (`transfer_file`, `delete_file`) require a one-shot confirm token minted at `ai.confirm_required` and validated server-side at `ai.execute`; unknown tools rejected. No shell tool exists in the policy | `TOOL_POLICY`, `pendingConfirm`, AI tests |
| Credential storage | Server: scrypt hashes + ephemeral HMAC secret. Android: Keystore (TEE) + EncryptedSharedPreferences. Windows: tauri-plugin-store. No secrets in repos or localStorage | `Identity.kt`, `main.rs` |

## Transport

- All client↔server traffic is WSS/TLS (cleartext disabled on Android via network security config; `ws://localhost` only for dev).
- STUN for NAT traversal in v0.1; **TURN (relay of last resort for media) is a roadmap item** — note that even a TURN relay would only carry DTLS-SRTP media, not keys.

## Cryptographic details

- ECDSA P-256/SHA-256 signatures (platform-standard: WebCrypto, node:crypto, Android Keystore).
- HKDF-SHA256 with info `ar-x-nexus-e2e-v1`, salt `arx-relay`; AES-256-GCM with per-message **random** 12-byte nonces (replaced deterministic nonces in testing — see test report).
- SHA-256 file integrity end-to-end (`file.progress` final checksum; laptop verifies).

## Known gaps / roadmap (honest)

1. **Per-transfer key exchange**: v0.1 seals file chunks with an identity-derived key; per-transfer ephemeral ECDH keys (forward secrecy per transfer) are planned for v0.2.
2. **TURN servers** for restrictive NATs (media plane) — planned.
3. **2FA for accounts** (TOTP) — planned; pairing + device signatures already limit token theft impact.
4. **PostgreSQL migration**: dev/test uses in-memory storage; `schema.sql` is the production target (same interfaces).
5. The Windows client's identity store uses tauri-plugin-store; wiring it through Windows DPAPI/Credential Manager is planned hardening.

## Reporting

Security issues in this repository should be reported privately to the repository owner before public disclosure.
