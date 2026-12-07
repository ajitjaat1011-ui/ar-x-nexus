# AR-X NEXUS — research & license report (v0.1)

*Compiled 22 Nov 2026; sources listed at the bottom. Every third-party choice below was license-checked before adoption; no third-party source code was copied into this repository.*

## 1. Prior-art / comparable projects

| Project | What it does | License | Commercial use? | Takeaway for AR-X |
|---|---|---|---|---|
| **RustDesk** | Remote desktop w/ self-hosted server (hbbs/hbbr) | **AGPL-3.0** (client + OSS server) | Allowed, but AGPL copyleft extends to modified server deployed as a service — proprietary forks must open their changes. Server Pro is paid ($9.90+/mo tiers) | Great architecture reference (rendezvous + relay + NaCl crypto). **Not used as a dependency** — AGPL incompatible with our licensing goals |
| **MeshCentral** | Remote management server | **Apache-2.0** | Yes, fully | Best-in-class commercial fit for remote-management patterns; studied for agent/server separation |
| **scrcpy** | USB/Wi-Fi screen mirror + input via ADB | **Apache-2.0** | Yes | Techniques only (display pipeline, input injection). We do NOT expose ADB; MediaProjection + Accessibility APIs are the sanctioned Android paths |
| **KDE Connect** | LAN device integration | GPL-2.0 | Yes, copyleft | Protocol design reference; not linked |
| **Syncthing** | P2P file sync | MPL-2.0 | Yes | File-transfer integrity/resume patterns; not linked |
| **WireGuard / Tailscale** | VPN mesh | GPL-2.0 / BSD-3 client (server closed) | Yes / yes | Considered as transport; deferred — our E2E sealed relay + WebRTC covers v0.1 without VPN complexity |
| **Apache Guacamole** | Clientless RDP/VNC/SSH gateway | Apache-2.0 | Yes | Wrong shape (needs existing desktop protocols) |

## 2. Chosen stack

| Layer | Choice | License | Why |
|---|---|---|---|
| Desktop shell | **Tauri 2** | MIT / Apache-2.0 | Small footprint vs Electron; OS secure storage; webview gives us WebRTC for free |
| Backend | **Node 20 + TypeScript + ws + zod** | MIT | Runs and is testable in this environment; single protocol package shared with the webview |
| Android | **Kotlin, OkHttp** | Apache-2.0 | Mature WS client; coroutines |
| Android WebRTC | **`io.getstream:stream-webrtc-android:1.3.10`** | BSD-3 | `org.webrtc:google-webrtc` is deprecated/gone from Maven; this is the maintained fork with identical `org.webrtc.*` API (incl. `ScreenCapturerAndroid`). Alt: `io.github.webrtc-sdk:android` |
| Crypto | **node:crypto / WebCrypto / Android Keystore** (ECDSA P-256, ECDH, HKDF-SHA256, AES-256-GCM) | — | Platform-native; no crypto dependency to audit beyond the standard libraries |

## 3. Android platform constraints (honest limits)

- **Screen capture** requires `MediaProjection` + a system consent dialog every session. There is no API to start it silently — by design. AR-X starts streaming only after that dialog is accepted.
- **Remote input** requires an `AccessibilityService` the user explicitly enables in system Settings. It can be disabled at any time; AR-X additionally hard-gates dispatch behind an active, user-approved screen session.
- **Background limits**: the agent must run as a **foreground service** with a persistent notification (Android 8+). This doubles as our "no stealth" guarantee.
- **Scoped storage**: the file bridge only reaches media covered by `READ_MEDIA_*` grants; path traversal is guarded.
- **Notification access** requires the user to enable the notification listener; forwarding is filtered by the user's app allow-list.

## 4. Decisions log

1. **Not RustDesk/AGPL** — commercial redistribution kept clean; ideas studied, code untouched.
2. **Not ADB over TCP** — explicitly forbidden by project rules; MediaProjection/Accessibility are the legitimate equivalents.
3. **Relay can't read data** — E2E sealed boxes; the cloud stores only identities, pairing and audit metadata (schema.sql has no content tables).
4. **AI v0.1 = rule-based parser**, honestly labeled. The confirm-token gate lives in the server so a future LLM can never self-authorize destructive tools.

## Sources (searched 22 Nov 2026)

- RustDesk licensing/server/pricing + AGPL analysis (web search)
- RustDesk 1.5.0 release notes (WebRTC + ID whitelist) (web search)
- MeshCentral vs RustDesk commercial-license comparison (web search)
- `org.webrtc:google-webrtc` deprecation; `stream-webrtc-android` maintained fork (web search)
