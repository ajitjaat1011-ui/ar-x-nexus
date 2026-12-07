/**
 * AR-X NEXUS — shared protocol: message envelope + catalog + E2E crypto.
 * Transport: JSON control messages over WebSocket; binary frames for relay/file data.
 * All control messages validate against the zod schemas in messages.ts.
 */
import { z } from "zod";

export const PROTOCOL_VERSION = 1 as const;

/* ------------------------------------------------------------------ envelope */
export const Envelope = z.object({
  v: z.literal(PROTOCOL_VERSION),
  id: z.string().min(8),
  type: z.string().min(3),
  ts: z.number().int().positive(),
  payload: z.record(z.unknown()).default({}),
});
export type Envelope = z.infer<typeof Envelope>;

export function envelope<T extends Record<string, unknown>>(type: string, payload: T, id: string): Envelope {
  return { v: PROTOCOL_VERSION, id, type, ts: Date.now(), payload };
}

/** Binary relay/file frame header: sessionId(8B hash) | seq(4B) | flags(2B) | reserved(2B) */
export const FRAME_HEADER_BYTES = 16;
export const FRAME_FLAG_FIN = 0x0001;
export const FRAME_FLAG_E2E = 0x0002;

export function encodeFrame(sessionId: string, seq: number, flags: number, body: Uint8Array): Uint8Array {
  const out = new Uint8Array(FRAME_HEADER_BYTES + body.length);
  const view = new DataView(out.buffer);
  // sessionId is a short hex string; pack its first 16 hex chars as 8 bytes
  for (let i = 0; i < 8; i++) view.setUint8(i, parseInt(sessionId.slice(i * 2, i * 2 + 2) || "00", 16));
  view.setUint32(8, seq, false);
  view.setUint16(12, flags, false);
  view.setUint16(14, 0, false);
  out.set(body, FRAME_HEADER_BYTES);
  return out;
}

export function decodeFrame(buf: Uint8Array): { sessionId: string; seq: number; flags: number; body: Uint8Array } {
  if (buf.length < FRAME_HEADER_BYTES) throw new Error("frame too short");
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let sessionId = "";
  for (let i = 0; i < 8; i++) sessionId += view.getUint8(i).toString(16).padStart(2, "0");
  return {
    sessionId,
    seq: view.getUint32(8, false),
    flags: view.getUint16(12, false),
    body: buf.subarray(FRAME_HEADER_BYTES),
  };
}
