# AR-X NEXUS — API reference (v0.1)

Base URL: `http://localhost:8787` (dev). WS endpoint: `ws://localhost:8787/ws`.
Envelope: `{ v: 1, id, type, ts, payload }` — validated by `packages/shared-protocol`.

## REST

| Method | Path | Auth | Body → Result |
|---|---|---|---|
| GET | `/health` | — | → `{ ok, ts }` |
| POST | `/api/register` | — | `{email, password≥8}` → `201 {accountId, token}` (409 email in use, 429 rate limited) |
| POST | `/api/login` | — | `{email, password}` → `200 {accountId, token}` (401 bad credentials) |
| GET | `/api/devices` | Bearer | → `{devices:[{deviceId,name,platform,paired,revoked,lastSeen}]}` |
| POST | `/api/devices/pair-code` | Bearer | `{ttlSec 60–900}` → `201 {code(8), expiresAt}` |
| POST | `/api/devices/revoke` | Bearer | `{deviceId}` → `200 {ok}` (kicks live WS sessions) |
| GET | `/api/audit` | Bearer | → `{entries:[{action,actor,target,at}]}` |

Tokens: compact HMAC-SHA256 `nx1.<b64url payload>.<b64url sig>`, 24 h expiry.

## WebSocket control messages

Auth sequence: server → `challenge {nonce}`; client → `auth.device {accountToken, deviceId, publicKeyPem, signatureB64, name}` (ECDSA P-256 over the nonce); server → `auth.ok` or `auth.error {reason}`.

| Type | Direction | Purpose |
|---|---|---|
| `pair.create` / `pair.created` | both ⇄ server | 8-char single-use pairing code |
| `pair.claim` / `pair.ok` | device → server | claim code (single-use, TTL-checked) |
| `device.list` / `device.list.result` | both ⇄ server | devices with online flags |
| `device.status` | server → both | online/offline (+ optional battery/network) |
| `device.revoke` / `device.revoked` | both ⇄ server | durable revocation; server closes sessions |
| `signal.offer` / `signal.answer` / `signal.ice` → `signal.inbound` | relayed | WebRTC signaling between paired devices |
| `stream.control {action:start/stop/quality, w,h,fps,bitrateKbps}` | laptop → phone | screen streaming |
| `input.event {action:tap/swipe/key/text/back/home/scroll, …}` | laptop → phone | remote input (gated by live session) |
| `file.list` / `file.list.result` | laptop ⇄ phone | browse |
| `file.get {path, transferId, resumeFrom}` / `file.put {path, transferId, size, sha256}` | laptop → phone | transfer control (pre-binds binary relay) |
| `file.progress {transferId, bytes, total, sha256?}` | phone → laptop | progress + integrity |
| `hw.request {sensor, grant}` / `hw.state` | laptop ⇄ phone | camera/mic/gps/battery/network |
| `notify.sync {enabled}` / `notify.event` | laptop ⇄ phone | filtered notification sync |
| `ai.command {text, targetDeviceId}` → `ai.plan` / `ai.confirm_required` | laptop ⇄ server | intent parse + confirm gate |
| `ai.execute {requestId, tool, args, confirmToken}` | laptop → server | dispatch (confirm token verified) |
| `tool.invoke {requestId, tool, args}` / `tool.result` | server ⇄ phone | whitelisted tool execution |
| `ping` / `pong`, `error {code, message}` | any | keepalive / errors |

## Binary relay frames

`sessionId(8B)|seq(4B BE)|flags(2B)|reserved(2B)` + body. Flags: `FIN=0x0001`, `E2E=0x0002`. Bodies are AES-256-GCM sealed boxes (nonce‖tag‖ciphertext — see `packages/shared-protocol/src/e2e.ts`); the server routes them opaquely and only to paired devices.

## Enforcement summary

- Every device-directed message passes **pairing + revocation** checks (`gateDeviceTraffic`).
- `auth.device` requires a **valid signature over the live server nonce** — stolen tokens alone cannot enroll a device.
- AI tools run only if whitelisted in `TOOL_POLICY`; `transfer_file`/`delete_file` additionally require the one-shot confirm token from `ai.confirm_required`.
- Per-IP token buckets: 20 auth actions + 240 general requests/messages, refilling continuously.
