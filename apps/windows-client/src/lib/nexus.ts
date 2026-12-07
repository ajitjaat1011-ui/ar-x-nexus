/**
 * AR-X NEXUS — Windows client protocol transport.
 * Owns the WebSocket to the cloud backend + device identity (ECDSA P-256 via
 * WebCrypto — see lib/webcrypto.ts). The private key is persisted through the
 * Tauri secure store (lib passed in), never localStorage.
 */
import { envelope, Envelope, encodeFrame, decodeFrame, FRAME_FLAG_FIN, FRAME_FLAG_E2E } from "@arx/shared-protocol/browser";
import { generateIdentity, signNonce, seal, sha256Hex, type Identity } from "./webcrypto";

export type ConnectionState = "disconnected" | "connecting" | "authenticating" | "online" | "error";

export interface DeviceInfo {
  deviceId: string; name: string; platform: string; paired: boolean; online: boolean; lastSeen: number;
}

type Handler = (payload: Record<string, unknown>) => void;

export class NexusClient {
  private ws: WebSocket | null = null;
  private handlers = new Map<string, Set<Handler>>();
  private keys: Identity | null = null;
  private challenge = "";
  deviceId = "";
  accountToken = "";
  serverUrl = "ws://localhost:8787/ws";
  state: ConnectionState = "disconnected";
  onState: (s: ConnectionState) => void = () => {};

  /** Load identity from secure storage, or generate + persist on first run. */
  async initIdentity(load: () => Promise<string | null>, save: (blob: string) => Promise<void>): Promise<void> {
    const stored = await load();
    if (stored) {
      this.keys = JSON.parse(stored) as Identity;
    } else {
      this.keys = await generateIdentity();
      await save(JSON.stringify(this.keys));
    }
    this.deviceId = (await sha256Hex(new TextEncoder().encode(this.keys.publicKeyPem))).slice(0, 32);
  }

  setState(s: ConnectionState) { this.state = s; this.onState(s); }

  connect(accountToken: string, serverUrl?: string): void {
    if (serverUrl) this.serverUrl = serverUrl;
    this.accountToken = accountToken;
    this.setState("connecting");
    this.ws = new WebSocket(this.serverUrl);

    this.ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") return this.onBinary(new Uint8Array(ev.data));
      const env = Envelope.parse(JSON.parse(ev.data));
      if (env.type === "challenge") {
        this.challenge = (env.payload as { nonce: string }).nonce;
        void this.authenticate();
      }
      const set = this.handlers.get(env.type);
      if (set) for (const h of set) h(env.payload as Record<string, unknown>);
    };
    this.ws.onclose = () => this.setState("disconnected");
    this.ws.onerror = () => this.setState("error");
  }

  private async authenticate(): Promise<void> {
    if (!this.keys) throw new Error("identity not initialised");
    this.setState("authenticating");
    this.send("auth.device", {
      accountToken: this.accountToken,
      deviceId: this.deviceId,
      publicKeyPem: this.keys.publicKeyPem,
      signatureB64: await signNonce(this.keys.privateKeyPem, this.challenge),
      name: "Windows Laptop",
    });
    this.on("auth.ok", () => this.setState("online"));
    this.on("auth.error", (p) => { this.setState("error"); console.error("auth failed", p); });
  }

  send(type: string, payload: Record<string, unknown>): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(JSON.stringify(envelope(type, payload, crypto.randomUUID())));
  }

  on(type: string, handler: Handler): () => void {
    if (!this.handlers.has(type)) this.handlers.set(type, new Set());
    this.handlers.get(type)!.add(handler);
    return () => this.handlers.get(type)!.delete(handler);
  }

  /* ---- pairing / devices ---- */
  createPairCode(ttlSec = 300) { this.send("pair.create", { ttlSec }); }
  listDevices() { this.send("device.list", {}); }
  revokeDevice(deviceId: string) { this.send("device.revoke", { deviceId }); }

  /* ---- phone screen (WebRTC) ---- */
  startPeerConnection(remoteDeviceId: string, onTrack: (stream: MediaStream) => void): RTCPeerConnection {
    const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
    pc.ontrack = (ev) => onTrack(ev.streams[0]);
    pc.onicecandidate = (ev) => {
      if (ev.candidate) this.send("signal.ice", { to: remoteDeviceId, candidate: ev.candidate.candidate, mid: ev.candidate.sdpMid });
    };
    return pc;
  }

  async negotiateOffer(pc: RTCPeerConnection, remoteDeviceId: string): Promise<void> {
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    this.send("signal.offer", { to: remoteDeviceId, sdp: offer.sdp ?? "" });
  }

  /* ---- input (feature C) ---- */
  sendInput(remoteDeviceId: string, action: "tap" | "swipe" | "key" | "text" | "back" | "home" | "scroll", coords: Record<string, unknown> = {}) {
    this.send("input.event", { to: remoteDeviceId, action, ...coords });
  }

  /* ---- files (feature D) ---- */
  requestFiles(remoteDeviceId: string, path: string, filter?: string) {
    this.send("file.list", { to: remoteDeviceId, path, filter });
  }
  requestFile(remoteDeviceId: string, path: string, transferId: string, resumeFrom = 0) {
    this.send("file.get", { to: remoteDeviceId, path, transferId, resumeFrom });
  }

  /** Stream a local file to the phone through the relay: sealed 32 KiB chunks. */
  async sendFile(remoteDeviceId: string, path: string, file: Blob, peerPublicKeyPem: string, resumeFrom = 0): Promise<string> {
    const transferId = crypto.randomUUID().replace(/-/g, "").slice(0, 16);
    const buf = new Uint8Array(await file.arrayBuffer());
    this.send("file.put", { to: remoteDeviceId, path, transferId, size: buf.length, sha256: await sha256Hex(buf) });
    const CHUNK = 32 * 1024;
    let seq = 1;
    for (let off = resumeFrom; off < buf.length; off += CHUNK) {
      const chunk = buf.slice(off, Math.min(off + CHUNK, buf.length));
      const sealed = await seal(peerPublicKeyPem, this.keys!.privateKeyPem, chunk);
      const last = off + CHUNK >= buf.length;
      this.sendBinaryFrame(transferId, seq++, FRAME_FLAG_E2E | (last ? FRAME_FLAG_FIN : 0), sealed);
    }
    return transferId;
  }

  /* ---- AI operator (feature G) ---- */
  askAI(text: string, targetDeviceId: string) { this.send("ai.command", { text, targetDeviceId }); }
  executeAI(requestId: string, tool: string, args: Record<string, unknown>, confirmToken: string | null, targetDeviceId: string) {
    this.send("ai.execute", { requestId, tool, args, confirmToken, targetDeviceId });
  }

  /* ---- binary relay ---- */
  private onBinary(bytes: Uint8Array): void {
    const frame = decodeFrame(bytes);
    const set = this.handlers.get("binary");
    if (set) for (const h of set) h({ frame: frame as unknown as Record<string, unknown> });
  }

  sendBinaryFrame(sessionId: string, seq: number, flags: number, body: Uint8Array): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) return;
    this.ws.send(encodeFrame(sessionId, seq, flags, body));
  }
}
