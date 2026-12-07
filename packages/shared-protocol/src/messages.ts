/**
 * AR-X NEXUS — message catalog. Every WS control message the v0.1 protocol defines.
 * Rules encoded here are enforced by the cloud backend:
 *  - devices must be paired before signaling/relay (unpaired => error + audit entry)
 *  - consequential AI tools require a confirm token
 */
import { z } from "zod";

const deviceRef = z.string().min(4).max(128);

export const MESSAGES = {
  /* ---------------- session / auth ---------------- */
  "hello": z.object({ client: z.enum(["windows", "android", "test"]), appVersion: z.string() }),
  "challenge": z.object({ nonce: z.string().min(16) }),
  "auth.device": z.object({
    accountToken: z.string().min(8),
    deviceId: deviceRef,
    publicKeyPem: z.string().min(16),
    signatureB64: z.string().min(8), // ECDSA P-256 over the challenge nonce
    name: z.string().min(1).max(64),
  }),
  "auth.ok": z.object({ deviceId: deviceRef, accountId: z.string(), sessionId: z.string() }),
  "auth.error": z.object({ reason: z.string() }),

  /* ---------------- feature A: discovery / pairing ---------------- */
  "device.register": z.object({ deviceId: deviceRef, publicKeyPem: z.string(), name: z.string(), platform: z.enum(["windows", "android"]) }),
  "device.list": z.object({}),
  "device.list.result": z.object({
    devices: z.array(z.object({
      deviceId: z.string(), name: z.string(), platform: z.string(),
      paired: z.boolean(), online: z.boolean(), lastSeen: z.number(),
      publicKeyPem: z.string().optional(),
    })),
  }),
  "device.status": z.object({ deviceId: deviceRef, online: z.boolean(), battery: z.number().min(-1).max(100).optional(), network: z.string().optional() }),
  "pair.create": z.object({ ttlSec: z.number().int().min(60).max(900).default(300) }),
  "pair.created": z.object({ code: z.string().length(8), expiresAt: z.number() }),
  "pair.claim": z.object({ code: z.string().length(8) }),
  "pair.ok": z.object({ deviceId: deviceRef, accountId: z.string() }),
  "device.revoke": z.object({ deviceId: deviceRef }),
  "device.revoked": z.object({ deviceId: deviceRef }),

  /* ---------------- features B/C: signaling + input ---------------- */
  "signal.offer": z.object({ to: deviceRef, sdp: z.string() }),
  "signal.answer": z.object({ to: deviceRef, sdp: z.string() }),
  "signal.ice": z.object({ to: deviceRef, candidate: z.string(), mid: z.string().nullable().default(null) }),
  "signal.inbound": z.object({ from: deviceRef, kind: z.enum(["offer", "answer", "ice"]), sdp: z.string(), candidate: z.string().optional(), mid: z.string().nullable().optional() }),
  "input.event": z.object({
    to: deviceRef,
    action: z.enum(["tap", "swipe", "key", "text", "back", "home", "scroll"]),
    x: z.number().optional(), y: z.number().optional(),
    x2: z.number().optional(), y2: z.number().optional(),
    text: z.string().max(512).optional(),
  }),
  "stream.control": z.object({ to: deviceRef, action: z.enum(["start", "stop", "quality"]), width: z.number().optional(), height: z.number().optional(), fps: z.number().optional(), bitrateKbps: z.number().optional() }),

  /* ---------------- feature D: files (control plane; bytes go over relay) ---------------- */
  "file.list": z.object({ to: deviceRef, path: z.string().max(512).default("/"), filter: z.string().max(120).optional(), dateFrom: z.string().optional(), dateTo: z.string().optional() }),
  "file.list.result": z.object({ requestId: z.string(), entries: z.array(z.object({ name: z.string(), path: z.string(), size: z.number(), isDir: z.boolean(), modified: z.number(), mime: z.string().optional() })) }),
  "file.get": z.object({ to: deviceRef, path: z.string().max(512), transferId: z.string(), resumeFrom: z.number().int().min(0).default(0) }),
  "file.put": z.object({ to: deviceRef, path: z.string().max(512), transferId: z.string(), size: z.number().int().min(0), sha256: z.string().length(64) }),
  "file.progress": z.object({ transferId: z.string(), bytes: z.number(), total: z.number(), sha256: z.string().optional() }),

  /* ---------------- feature E: hardware bridge ---------------- */
  "hw.request": z.object({ to: deviceRef, sensor: z.enum(["camera", "mic", "gps", "battery", "network"]), grant: z.boolean() }),
  "hw.state": z.object({ sensor: z.string(), active: z.boolean(), value: z.unknown().optional() }),

  /* ---------------- feature F: notifications ---------------- */
  "notify.sync": z.object({ to: deviceRef, enabled: z.boolean() }),
  "notify.event": z.object({ appName: z.string(), title: z.string().max(200), body: z.string().max(500), at: z.number() }),

  /* ---------------- feature G: AI operator ---------------- */
  "ai.command": z.object({ text: z.string().min(2).max(400), targetDeviceId: deviceRef }),
  "ai.plan": z.object({
    requestId: z.string(), tool: z.string(), args: z.record(z.unknown()),
    requiresConfirmation: z.boolean(), confirmToken: z.string().nullable().default(null),
    explanation: z.string(),
  }),
  "ai.confirm_required": z.object({ requestId: z.string(), confirmToken: z.string(), action: z.string() }),
  "ai.execute": z.object({ requestId: z.string(), tool: z.string(), args: z.record(z.unknown()), confirmToken: z.string().nullable().default(null) }),
  "tool.invoke": z.object({ requestId: z.string(), tool: z.string(), args: z.record(z.unknown()) }),
  "tool.result": z.object({ requestId: z.string(), ok: z.boolean(), data: z.unknown().optional(), error: z.string().optional() }),

  /* ---------------- shared ---------------- */
  "error": z.object({ code: z.string(), message: z.string() }),
  "ping": z.object({}),
  "pong": z.object({}),
} as const;

export type MessageType = keyof typeof MESSAGES;

/** Tool registry semantics used by the AI operator. */
export const TOOL_POLICY: Record<string, { requiresConfirmation: boolean; description: string }> = {
  "list_files": { requiresConfirmation: false, description: "List files in a directory on the phone" },
  "find_files": { requiresConfirmation: false, description: "Search files by name/extension/date" },
  "battery_status": { requiresConfirmation: false, description: "Read phone battery and network status" },
  "show_screen": { requiresConfirmation: false, description: "Start screen streaming (MediaProjection consent required on-device)" },
  "transfer_file": { requiresConfirmation: true, description: "Transmit a file between devices" },
  "delete_file": { requiresConfirmation: true, description: "Delete a file on the phone — always requires explicit confirmation" },
};
