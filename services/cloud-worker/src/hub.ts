/**
 * AR-X NEXUS — Durable Object hub: auth, pairing, devices, signaling, dumb-pipe
 * relay (E2E sealed boxes it cannot read), AI tool gate, rate limits, audit log.
 * Same protocol + semantics as the Node server (services/cloud-backend) — the
 * shared black-box integration suite runs against both.
 */
import { Envelope, envelope, encodeFrame, decodeFrame, TOOL_POLICY } from "@arx/shared-protocol/browser";

interface Device {
  deviceId: string; accountId: string; publicKeyPem: string; name: string;
  platform: string; paired: boolean; revoked: boolean; lastSeen: number;
}
interface User { id: string; email: string; passwordHash: string; createdAt: number }
interface PairCode { code: string; accountId: string; expiresAt: number; used: boolean }
type Attachment = { challenge: string; accountId: string | null; deviceId: string | null; authed: boolean; lastAiTarget: string | null };

export class NexusHub implements DurableObject {
  private buckets = new Map<string, { tokens: number; last: number }>();
  private relayRoutes = new Map<string, { from: WebSocket; to: WebSocket | null; toDevice: string | null }>();
  private pendingConfirm = new Map<string, { requestId: string; tool: string; args: Record<string, unknown>; accountId: string; issued: number }>();

  constructor(private state: DurableObjectState, private env: { NEXUS_HMAC_SECRET?: string }) {}

  private allow(key: string, capacity: number, refillPerSec: number): boolean {
    const now = Date.now();
    const b = this.buckets.get(key) ?? { tokens: capacity, last: now };
    b.tokens = Math.min(capacity, b.tokens + ((now - b.last) / 1000) * refillPerSec);
    b.last = now;
    const ok = b.tokens >= 1;
    if (ok) b.tokens -= 1;
    this.buckets.set(key, b);
    return ok;
  }

  private async secret(): Promise<string> {
    if (this.env.NEXUS_HMAC_SECRET) return this.env.NEXUS_HMAC_SECRET;
    let s = await this.state.storage.get<string>("hmacSecret");
    if (!s) {
      s = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
      await this.state.storage.put("hmacSecret", s);
    }
    return s;
  }

  private async audit(action: string, actor: string, target: string, meta: unknown = {}) {
    const list = (await this.state.storage.get<any[]>("audit")) ?? [];
    list.push({ id: crypto.randomUUID(), at: Date.now(), action, actor, target, meta });
    if (list.length > 2000) list.splice(0, list.length - 2000);
    await this.state.storage.put("audit", list);
  }

  /* ----------------------------- entry points ----------------------------- */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // WebSocket upgrade: accept via the hibernation API and issue the auth challenge.
    if (url.pathname === "/ws") {
      if ((request.headers.get("Upgrade") ?? "").toLowerCase() !== "websocket") {
        return new Response("WebSocket endpoint — connect with a WS client", { status: 426 });
      }
      const pair = new WebSocketPair();
      const [client, server] = [pair[0], pair[1]];
      this.state.acceptWebSocket(server);
      const att: Attachment = {
        challenge: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(24)))),
        accountId: null, deviceId: null, authed: false, lastAiTarget: null,
      };
      this.setAtt(server, att);
      this.send(server, "challenge", { nonce: att.challenge });
      return new Response(null, { status: 101, webSocket: client });
    }

    const ip = request.headers.get("cf-connecting-ip") ?? "unknown";
    if (!this.allow(`http:${ip}`, 240, 8)) { await request.text().catch(() => ""); return json(429, { error: "rate_limited" }); }

    // Read the body exactly once, up front — returning early without consuming it
    // wedges miniflare's error pipeline ("Can't read from request stream…").
    const rawBody = await request.text().catch(() => "");
    const body = (): Record<string, unknown> => { try { return JSON.parse(rawBody || "{}"); } catch { return {}; } };

    if (url.pathname === "/health") return json(200, { ok: true, ts: Date.now(), hub: "durable" });

    if (url.pathname === "/api/register" && request.method === "POST") {
      if (!this.allow(`register:${ip}`, 20, 0.5)) return json(429, { error: "rate_limited" });
      const email = String(body().email ?? ""); const password = String(body().password ?? "");
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return json(400, { error: "bad_request" });
      if (password.length < 8) return json(400, { error: "bad_request" });
      if (await this.state.storage.get(`user:${email}`)) return json(409, { error: "email_in_use" });
      const user: User = { id: crypto.randomUUID(), email, passwordHash: await hashPasswordLocal(password), createdAt: Date.now() };
      await this.state.storage.put(`user:${email}`, user);
      await this.state.storage.put(`userById:${user.id}`, user);
      await this.audit("account.register", user.id, "-");
      return json(201, { accountId: user.id, token: await issueTokenLocal(await this.secret(), user.id) });
    }

    if (url.pathname === "/api/login" && request.method === "POST") {
      if (!this.allow(`login:${ip}`, 20, 0.5)) return json(429, { error: "rate_limited" });
      const user = await this.state.storage.get<User>(`user:${String(body().email ?? "")}`);
      const ok = user && await verifyPasswordLocal(String(body().password ?? ""), user.passwordHash);
      if (!ok) return json(401, { error: "invalid_credentials" });
      await this.audit("account.login", user!.id, "-");
      return json(200, { accountId: user!.id, token: await issueTokenLocal(await this.secret(), user!.id) });
    }

    // token-authed REST
    const auth = await verifyTokenLocal(await this.secret(), (request.headers.get("authorization") ?? "").replace("Bearer ", ""));
    if (!auth) return json(401, { error: "unauthorized" });

    if (url.pathname === "/api/devices" && request.method === "GET") {
      const devices = await this.listDevices(auth.sub);
      return json(200, { devices: devices.map((d) => ({ deviceId: d.deviceId, name: d.name, platform: d.platform, paired: d.paired, revoked: d.revoked, lastSeen: d.lastSeen })) });
    }
    if (url.pathname === "/api/devices/pair-code" && request.method === "POST") {
      const ttlSec = Math.min(900, Math.max(60, Number(body().ttlSec ?? 300)));
      const code = newPairCodeLocal();
      await this.state.storage.put(`pair:${code}`, { code, accountId: auth.sub, expiresAt: Date.now() + ttlSec * 1000, used: false } satisfies PairCode);
      await this.audit("pair.create", auth.sub, code);
      return json(201, { code, expiresAt: Date.now() + ttlSec * 1000 });
    }
    if (url.pathname === "/api/devices/revoke" && request.method === "POST") {
      const dev = await this.state.storage.get<Device>(`device:${String(body().deviceId ?? "")}`);
      if (!dev || dev.accountId !== auth.sub) return json(404, { error: "not_found" });
      dev.revoked = true; dev.paired = false;
      await this.state.storage.put(`device:${dev.deviceId}`, dev);
      await this.kickDevice(dev.deviceId);
      await this.audit("device.revoke", auth.sub, dev.deviceId);
      return json(200, { ok: true });
    }
    if (url.pathname === "/api/audit" && request.method === "GET") {
      return json(200, { entries: ((await this.state.storage.get<any[]>("audit")) ?? []).slice(-200) });
    }
    return json(404, { error: "not_found" });
  }

  /* ----------------------------- WebSocket (hibernation API) ----------------------------- */
  async webSocketMessage(ws: WebSocket, data: string | ArrayBuffer): Promise<void> {
    const ip = "ws";
    if (!this.allow(`ws:${ip}`, 240, 8)) return this.send(ws, "error", { code: "rate_limited", message: "too many messages" });
    if (data instanceof ArrayBuffer) return this.handleBinary(ws, data);
    let env;
    try { env = Envelope.parse(JSON.parse(data)); } catch { return this.send(ws, "error", { code: "bad_message", message: "invalid envelope" }); }
    try { await this.handleControl(ws, env); } catch (err) {
      this.send(ws, "error", { code: "bad_message", message: String(err).slice(0, 200) });
    }
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    const att = this.att(ws);
    if (att.deviceId) {
      const online = this.socketsOf(att.deviceId).filter((s) => s !== ws);
      if (online.length === 0) await this.broadcastStatus(att.deviceId, false);
    }
    for (const [, r] of this.relayRoutes) {
      if (r.from === ws) r.from = null as unknown as WebSocket;
      if (r.to === ws) r.to = null;
    }
  }

  private att(ws: WebSocket): Attachment {
    return (ws.deserializeAttachment() as Attachment) ?? { challenge: "", accountId: null, deviceId: null, authed: false, lastAiTarget: null };
  }
  private setAtt(ws: WebSocket, att: Attachment) { ws.serializeAttachment(att); }

  private socketsOf(deviceId: string): WebSocket[] {
    return this.state.getWebSockets().filter((s) => (s.deserializeAttachment() as Attachment | null)?.deviceId === deviceId);
  }
  private accountSockets(accountId: string): WebSocket[] {
    return this.state.getWebSockets().filter((s) => (s.deserializeAttachment() as Attachment | null)?.accountId === accountId);
  }

  private send(ws: WebSocket, type: string, payload: Record<string, unknown>) {
    try { ws.send(JSON.stringify(envelope(type, payload, crypto.randomUUID()))); } catch { /* socket gone */ }
  }

  private async handleControl(ws: WebSocket, env: { type: string; payload: unknown }): Promise<void> {
    const att = this.att(ws);
    const p = (env.payload ?? {}) as Record<string, any>;

    switch (env.type) {
      case "ping": return this.send(ws, "pong", {});
      case "hello": return;

      case "auth.device": {
        const token = await verifyTokenLocal(await this.secret(), String(p.accountToken ?? ""));
        if (!token) return this.send(ws, "auth.error", { reason: "invalid_token" });
        if (!await verifyDeviceSignatureLocal(String(p.publicKeyPem ?? ""), att.challenge, String(p.signatureB64 ?? ""))) {
          await this.audit("auth.bad_signature", token.sub, String(p.deviceId ?? ""));
          return this.send(ws, "auth.error", { reason: "bad_signature" });
        }
        const id = String(p.deviceId ?? "");
        let dev = await this.state.storage.get<Device>(`device:${id}`);
        if (dev && dev.revoked) {
          await this.audit("auth.revoked_blocked", token.sub, id);
          return this.send(ws, "auth.error", { reason: "device_revoked" });
        }
        if (!dev) {
          dev = { deviceId: id, accountId: token.sub, publicKeyPem: String(p.publicKeyPem), name: String(p.name ?? "device"), platform: "unknown", paired: false, revoked: false, lastSeen: Date.now() };
        }
        dev.lastSeen = Date.now();
        dev.publicKeyPem = String(p.publicKeyPem);
        dev.name = String(p.name ?? dev.name);
        await this.state.storage.put(`device:${id}`, dev);
        att.accountId = token.sub; att.deviceId = id; att.authed = true;
        this.setAtt(ws, att);
        await this.audit("device.auth", token.sub, id);
        this.send(ws, "auth.ok", { deviceId: id, accountId: token.sub, sessionId: crypto.randomUUID() });
        return this.broadcastStatus(id, true);
      }

      case "device.register": {
        if (!att.authed || !att.deviceId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const dev = (await this.state.storage.get<Device>(`device:${att.deviceId}`))!;
        dev.name = String(p.name ?? dev.name); dev.platform = String(p.platform ?? dev.platform); dev.publicKeyPem = String(p.publicKeyPem ?? dev.publicKeyPem);
        await this.state.storage.put(`device:${dev.deviceId}`, dev);
        return;
      }

      case "device.list": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const devices = await this.listDevices(att.accountId);
        return this.send(ws, "device.list.result", {
          devices: devices.map((d) => ({ deviceId: d.deviceId, name: d.name, platform: d.platform, paired: d.paired && !d.revoked, online: this.socketsOf(d.deviceId).length > 0, lastSeen: d.lastSeen, publicKeyPem: d.publicKeyPem })),
        });
      }

      case "pair.create": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const ttlSec = Math.min(900, Math.max(60, Number(p.ttlSec ?? 300)));
        const code = newPairCodeLocal();
        await this.state.storage.put(`pair:${code}`, { code, accountId: att.accountId, expiresAt: Date.now() + ttlSec * 1000, used: false } satisfies PairCode);
        await this.audit("pair.create", att.accountId, code);
        return this.send(ws, "pair.created", { code, expiresAt: Date.now() + ttlSec * 1000 });
      }

      case "pair.claim": {
        if (!att.authed || !att.accountId || !att.deviceId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const pc = await this.state.storage.get<PairCode>(`pair:${String(p.code ?? "")}`);
        if (!pc || pc.used || pc.expiresAt < Date.now()) {
          await this.audit("pair.invalid", att.accountId, att.deviceId);
          return this.send(ws, "error", { code: "pair_invalid", message: "code invalid, used, or expired" });
        }
        pc.used = true;
        await this.state.storage.put(`pair:${pc.code}`, pc);
        const dev = (await this.state.storage.get<Device>(`device:${att.deviceId}`))!;
        dev.paired = true; dev.accountId = pc.accountId; dev.revoked = false;
        await this.state.storage.put(`device:${dev.deviceId}`, dev);
        await this.audit("pair.ok", pc.accountId, dev.deviceId);
        for (const s of this.accountSockets(pc.accountId)) this.send(s, "pair.ok", { deviceId: dev.deviceId, accountId: pc.accountId });
        return;
      }

      case "device.revoke": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const dev = await this.state.storage.get<Device>(`device:${String(p.deviceId ?? "")}`);
        if (!dev || dev.accountId !== att.accountId) return this.send(ws, "error", { code: "not_found", message: "device not found" });
        dev.revoked = true; dev.paired = false;
        await this.state.storage.put(`device:${dev.deviceId}`, dev);
        await this.kickDevice(dev.deviceId);
        await this.audit("device.revoke", att.accountId, dev.deviceId);
        return this.send(ws, "device.revoked", { deviceId: dev.deviceId });
      }

      case "signal.offer":
      case "signal.answer":
      case "signal.ice":
      case "input.event":
      case "stream.control":
      case "file.list":
      case "file.get":
      case "file.put":
      case "hw.request":
      case "notify.sync":
      case "tool.invoke": {
        const to = String(p.to ?? "");
        const gate = await this.gateDeviceTraffic(att, to);
        if (gate) return this.send(ws, "error", gate);
        const kind = env.type === "signal.offer" ? "offer" : env.type === "signal.answer" ? "answer" : env.type === "signal.ice" ? "ice" : null;
        if (kind) {
          return this.sendTo(to, "signal.inbound", { from: att.deviceId, kind, sdp: String(p.sdp ?? p.candidate ?? ""), candidate: p.candidate, mid: p.mid ?? null });
        }
        if ((env.type === "file.get" || env.type === "file.put") && typeof p.transferId === "string") {
          this.relayRoutes.set(p.transferId, { from: ws, to: null, toDevice: to });
        }
        return this.sendTo(to, env.type, { ...p, from: att.deviceId });
      }

      case "file.list.result":
      case "file.progress":
      case "hw.state":
      case "notify.event":
      case "tool.result": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        for (const s of this.accountSockets(att.accountId)) if (s !== ws) this.send(s, env.type, { ...p, from: att.deviceId });
        return;
      }

      case "ai.command": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        att.lastAiTarget = String(p.targetDeviceId ?? "");
        this.setAtt(ws, att);
        const plan = parseIntentLocal(String(p.text ?? ""));
        const policy = TOOL_POLICY[plan.tool];
        const requestId = crypto.randomUUID();
        const needsConfirm = policy ? policy.requiresConfirmation : true;
        if (needsConfirm) {
          const token = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
          this.pendingConfirm.set(token, { requestId, tool: plan.tool, args: plan.args, accountId: att.accountId, issued: Date.now() });
          this.send(ws, "ai.plan", { requestId, tool: plan.tool, args: plan.args, requiresConfirmation: true, confirmToken: null, explanation: plan.explanation });
          return this.send(ws, "ai.confirm_required", { requestId, confirmToken: token, action: `${plan.tool} ${JSON.stringify(plan.args)}` });
        }
        this.send(ws, "ai.plan", { requestId, tool: plan.tool, args: plan.args, requiresConfirmation: false, confirmToken: null, explanation: plan.explanation });
        return this.dispatchTool(att, requestId, plan.tool, plan.args, att.lastAiTarget);
      }

      case "ai.execute": {
        if (!att.accountId) return this.send(ws, "error", { code: "unauthorized", message: "auth first" });
        const policy = TOOL_POLICY[p.tool as string];
        if (policy?.requiresConfirmation) {
          const pending = p.confirmToken ? this.pendingConfirm.get(String(p.confirmToken)) : null;
          if (!pending || pending.accountId !== att.accountId || pending.tool !== p.tool) {
            await this.audit("ai.confirm_denied", att.accountId, String(p.tool));
            return this.send(ws, "error", { code: "confirmation_required", message: "this action requires a valid confirm token" });
          }
          this.pendingConfirm.delete(String(p.confirmToken));
        }
        return this.dispatchTool(att, String(p.requestId), String(p.tool), (p.args ?? {}) as Record<string, unknown>, String(p.targetDeviceId ?? att.lastAiTarget ?? ""));
      }

      default:
        return this.send(ws, "error", { code: "unhandled", message: env.type });
    }
  }

  private async dispatchTool(att: Attachment, requestId: string, tool: string, args: Record<string, unknown>, targetDevice: string) {
    const gate = await this.gateDeviceTraffic(att, targetDevice);
    if (gate) return this.sendTo(att.deviceId!, "error", gate);
    await this.audit("ai.tool_dispatch", att.accountId ?? "-", targetDevice, { tool });
    return this.sendTo(targetDevice, "tool.invoke", { requestId, tool, args });
  }

  private async gateDeviceTraffic(att: Attachment, to: string): Promise<{ code: string; message: string } | null> {
    if (!att.authed || !att.accountId || !att.deviceId) return { code: "unauthorized", message: "auth first" };
    const dev = await this.state.storage.get<Device>(`device:${to}`);
    if (!dev || dev.revoked) return { code: "device_unavailable", message: "target device not found or revoked" };
    if (!dev.paired) return { code: "not_paired", message: "devices must be paired before signalling" };
    return null;
  }

  private sendTo(deviceId: string, type: string, payload: Record<string, unknown>) {
    for (const s of this.socketsOf(deviceId)) this.send(s, type, payload);
  }

  private async kickDevice(deviceId: string) {
    for (const s of this.socketsOf(deviceId)) {
      this.send(s, "device.revoked", { deviceId });
      try { s.close(4001, "device revoked"); } catch { /* already closed */ }
    }
  }

  private async broadcastStatus(deviceId: string, online: boolean) {
    const dev = await this.state.storage.get<Device>(`device:${deviceId}`);
    if (!dev) return;
    for (const s of this.accountSockets(dev.accountId)) this.send(s, "device.status", { deviceId, online });
  }

  private async listDevices(accountId: string): Promise<Device[]> {
    const out: Device[] = [];
    const map = await this.state.storage.list<Device>({ prefix: "device:" });
    for (const [, d] of map) if (d.accountId === accountId) out.push(d);
    return out;
  }

  /* ----------------------------- relay (binary, E2E sealed) ----------------------------- */
  private handleBinary(ws: WebSocket, buf: ArrayBuffer): void {
    const att = this.att(ws);
    if (!att.authed || !att.deviceId) return;
    const frame = decodeFrame(new Uint8Array(buf));
    let route = this.relayRoutes.get(frame.sessionId);
    if (!route) {
      route = { from: ws, to: null, toDevice: null };
      this.relayRoutes.set(frame.sessionId, route);
    }
    if (route.from !== ws && !route.to) route.to = ws;
    let peer: WebSocket | null = route.from === ws ? route.to : route.from;
    if (!peer && route.toDevice) {
      const socks = this.socketsOf(route.toDevice);
      peer = socks.length > 0 ? socks[0] : null;
      if (route.from === ws) route.to = peer;
    }
    if (peer) {
      try { peer.send(encodeFrame(frame.sessionId, frame.seq, frame.flags, frame.body).buffer as ArrayBuffer); } catch { /* gone */ }
    }
    if (frame.flags & 0x0001) this.relayRoutes.delete(frame.sessionId);
  }
}

/* ---------- shared helpers (imported from a side module keeps this file lean) ---------- */
import { hashPassword as hashPasswordLocal, verifyPassword as verifyPasswordLocal, issueToken as issueTokenLocal, verifyToken as verifyTokenLocal, verifyDeviceSignature as verifyDeviceSignatureLocal, newPairCode as newPairCodeLocal } from "./auth.js";

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "authorization, content-type",
      "access-control-allow-methods": "GET, POST, OPTIONS",
    },
  });
}

/** Rule-based intent parser (v0.1 — honest: not an LLM). Mirrors services/cloud-backend/src/ai/intent.ts */
function parseIntentLocal(text: string): { tool: string; args: Record<string, unknown>; explanation: string } {
  const t = text.toLowerCase().trim();
  const day = 86400e3;
  if (/(delete|मिटाओ|हटाओ)/.test(t)) return { tool: "delete_file", args: { query: t.replace(/delete|मिटाओ|हटाओ/g, "").trim() }, explanation: "Delete files matching the query. Destructive — requires explicit confirmation." };
  if (/(battery|बैटरी)/.test(t)) return { tool: "battery_status", args: {}, explanation: "Read phone battery and network status (read-only)." };
  if (/(screen|स्क्रीन)/.test(t) && /(show|mirror|see|दिखाओ|view)/.test(t)) return { tool: "show_screen", args: { quality: /low|कम/.test(t) ? "low" : "high" }, explanation: "Request screen streaming. The phone will still show a system MediaProjection consent dialog." };
  if (/(screenshot|स्क्रीनशॉट)/.test(t)) {
    const dateFrom = /yesterday|कल/.test(t) ? new Date(Date.now() - day).toISOString().slice(0, 10) : undefined;
    return { tool: "find_files", args: { dir: "DCIM/Screenshots", ext: "png,jpg", dateFrom }, explanation: "Search screenshots folder" + (dateFrom ? ` for ${dateFrom}` : "") + "." };
  }
  if (/(video|वीडियो)/.test(t) && /(latest|newest|recent|transfer|send|भेजो|नया|ताज़ा)/.test(t)) return { tool: "transfer_file", args: { dir: "DCIM/Camera", ext: "mp4", newest: true }, explanation: "Transfer the newest video to the laptop. This transmits file data and requires confirmation." };
  if (/(file|फ़ाइल|folder|फ़ोल्डर)/.test(t) && /(list|show|find|दिखाओ|खोजो|ढूँढो)/.test(t)) return { tool: "list_files", args: { dir: "/" }, explanation: "List files on the phone (read-only)." };
  return { tool: "unknown", args: { text }, explanation: "No supported intent matched. v0.1 supports: battery, show screen, find screenshots, transfer latest video, list files, delete (with confirmation)." };
}
