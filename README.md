# AR-X NEXUS

**Wireless distributed personal computing.** Your Windows PC talks to your Android phone over the internet — no USB — through a cloud coordination layer that can never read your data.

Three components:

| Component | Path | Stack | Status |
|---|---|---|---|
| **Cloud backend** | `services/cloud-backend/` | Node 20, TypeScript, `ws`, `zod`, vitest | ✅ implemented + **16/16 integration tests passing** |
| **Shared protocol** | `packages/shared-protocol/` | TypeScript, zod, node:crypto | ✅ implemented + exercised by tests |
| **Nexus Client (Windows)** | `apps/windows-client/` | Tauri 2, React 18, TS | ✅ source complete · ⚠️ not compiled here (no Rust/Windows toolchain in this environment) |
| **Nexus Agent (Android)** | `apps/android-agent/` | Kotlin, OkHttp, WebRTC (`stream-webrtc-android`) | ✅ source complete · ⚠️ not compiled here (no Android SDK in this environment) |

> **Honest engineering statement.** The backend, protocol, E2E crypto and every wire interaction in the v0.1 milestone are covered by a real test suite (`services/cloud-backend/tests/integration.test.ts`) that runs the actual server over real WebSockets — pairing, signed-nonce auth, signaling routing, sealed relay with SHA-256 integrity, reconnect, revocation, rate limiting and the AI confirm-gate. The two client apps are complete source trees with exact build commands below, but they have **not** been compiled in this environment and no claim is made that they build unmodified. `ROADMAP.md` tracks what is done vs. what is next. Nothing here is a mockup pretending to work.

## Quick start (backend — runs anywhere with Node 20)

```bash
cd services/cloud-backend
npm install
npm test          # 16 integration tests against the real server
npm run dev       # cloud backend on :8787 (PORT=… to change)
curl localhost:8787/health
```

## Windows client

Requires: Windows 10+, [Rust (rustup, MSVC toolchain)](https://rustup.rs), Node 20, Tauri 2 prerequisites (`WebView2` — preinstalled on Win 11).

```bash
cd apps/windows-client
npm install
npm run typecheck     # TS check (works anywhere)
npm run tauri dev     # Windows: launches the desktop app
npm run tauri build   # Windows: produces MSI + NSIS installers
```

## Android agent

Requires: Android Studio (or SDK 35 + JDK 17), a physical device (MediaProjection/Accessibility need real hardware).

```bash
cd apps/android-agent
./gradlew assembleDebug           # APK in app/build/outputs/apk/debug/
./gradlew installDebug            # USB install; then pair with the code from the laptop
```

## Pairing flow (the v0.1 milestone)

1. **Register** — `POST /api/register {email, password}` → account token (`nx1.…`).
2. **Pair** — laptop clicks *Generate code* → 8-char single-use code (TTL ≤ 15 min).
3. **Claim** — agent authenticates its device identity (ECDSA P-256 signature over the server's one-time nonce — the account token alone is **not** enough) and claims the code.
4. **Connect** — both devices see each other online; WebRTC signaling is relayed; file bytes flow through the E2E-sealed relay (AES-256-GCM boxes the server cannot open).
5. **Revoke** — one click kills live sessions and blocks re-authentication until re-paired.

## Security model (summary — full text in `docs/security/SECURITY.md`)

- Device identity: **ECDSA P-256**, private key in Android Keystore / Tauri secure store.
- Transport auth: HMAC-SHA256 tokens; **server challenge signed per connection** (anti-replay).
- Data confidentiality: **ECDH P-256 → HKDF-SHA256 → AES-256-GCM** sealed boxes; relay is a dumb pipe.
- Pairing codes: 8-char, single-use, TTL-bounded, rate-limited.
- Revocation is durable and immediate; sessions expire after 24 h; audit log for auth/pair/transfer/tool/revoke events.
- Rate limiting on every REST + WS message.
- **No ADB, no debug ports, no stealth mode.** The agent runs as a visible foreground service with a persistent notification; the user can stop it and revoke access at any time. Remote input only works while an approved screen session is live.

## AI operator

Rule-based intent parser in v0.1 (`services/cloud-backend/src/ai/intent.ts`) — **documented honestly as such, not an LLM**. The parser slot is pluggable. Tools are whitelisted (`TOOL_POLICY` in the protocol package): `list_files`, `find_files`, `battery_status`, `show_screen` are free; `transfer_file`, `delete_file` require a **user-approved confirm token** enforced server-side. There is no unrestricted shell tool and no way for the AI to grant itself permissions.

## Repository layout

```
packages/shared-protocol/   wire format, message catalog, E2E crypto
services/cloud-backend/     auth, pairing, devices, signaling, relay, AI gate, audit
apps/windows-client/        Tauri 2 desktop client (9 sections)
apps/android-agent/         Kotlin agent (MediaProjection, Accessibility, files, hw, notify)
docs/                       research, architecture, security, API, DB schema
tests/                      integration/security/performance (integration lives in the backend package)
infrastructure/deployment/  deployment notes (nothing deployed — see below)
```

## Deployment status

**Nothing is deployed.** The backend runs locally (`npm run dev`). Per project rules, deployment to paid infrastructure or publishing requires explicit approval first.

## Licensing

Own code: MIT OR Apache-2.0. Third-party choices were license-vetted (see `docs/research/REPORT.md`): Tauri (MIT/Apache-2.0), OkHttp (Apache-2.0), WebRTC via `stream-webrtc-android` (BSD-3), scrcpy/ADB studied for techniques only (Apache-2.0) — **no code copied**. RustDesk (AGPL-3.0) and GPL components were deliberately not used as dependencies to keep the project commercially redistributable.

## License

MIT — see [LICENSE](LICENSE).
