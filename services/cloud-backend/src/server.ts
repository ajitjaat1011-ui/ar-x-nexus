/**
 * AR-X NEXUS cloud backend — auth, devices, pairing, signaling, relay, AI tool gate.
 * Storage is abstracted (memory for dev/tests, PostgreSQL schema provided in schema.sql).
 * The relay never terminates E2E encryption: sealed boxes pass through untouched.
 */
import { createServer, IncomingMessage, Server } from "node:http";
import { WebSocketServer, WebSocket } from "ws";
import { randomBytes, randomUUID, createHash, scryptSync, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { Envelope, envelope, decodeFrame, encodeFrame, verifyNonce, TOOL_POLICY } from "@arx/shared-protocol";
import { parseIntent } from "./ai/intent.js";

/* ============================== types ============================== */
export interface User { id: string; email: string; passwordHash: string; createdAt: number }
export interface Device {
  deviceId: string; accountId: string; publicKeyPem: string; name: string;
  platform: string; paired: boolean; revoked: boolean; lastSeen: number;
}
export interface PairCode { code: string; accountId: string; expiresAt: number; used: boolean }
export interface AuditEntry { id: string; at: number; action: string; actor: string; target: string; meta: unknown }

export interface Storage {
  createUser(u: User): Promise<void>;
  findUserByEmail(email: string): Promise<User | null>;
  findUserById(id: string): Promise<User | null>;
  putDevice(d: Device): Promise<void>;
  getDevice(deviceId: string): Promise<Device | null>;
  listDevices(accountId: string): Promise<Device[]>;
  putPairCode(p: PairCode): Promise<void>;
  getPairCode(code: string): Promise<PairCode | null>;
  appendAudit(e: AuditEntry): Promise<void>;
  listAudit(limit: number): Promise<AuditEntry[]>;
}

export class MemoryStorage implements Storage {
  users = new Map<string, User>();
  devices = new Map<string, Device>();
  pairs = new Map<string, PairCode>();
  audit: AuditEntry[] = [];
  async createUser(u: User) { this.users.set(u.id, u); }
  async findUserByEmail(email: string) { for (const u of this.users.values()) if (u.email === email) return u; return null; }
  async findUserById(id: string) { return this.users.get(id) ?? null; }
  async putDevice(d: Device) { this.devices.set(d.deviceId, d); }
  async getDevice(id: string) { return this.devices.get(id) ?? null; }
  async listDevices(accountId: string) { return [...this.devices.values()].filter((d) => d.accountId === accountId); }
  async putPairCode(p: PairCode) { this.pairs.set(p.code, p); }
  async getPairCode(code: string) { return this.pairs.get(code) ?? null; }
  async appendAudit(e: AuditEntry) { this.audit.push(e); if (this.audit.length > 5000) this.audit.shift(); }
  async listAudit(limit: number) { return this.audit.slice(-limit); }
}

/* ============================== tokens (HMAC-SHA256 compact) ============================== */
export class TokenService {
  constructor(private secret: Buffer) {}
  issue(accountId: string, ttlMs = 24 * 3600e3): string {
    const payload = Buffer.from(JSON.stringify({ sub: accountId, exp: Date.now() + ttlMs })).toString("base64url");
    const sig = createHash("sha256").update(this.secret).update(payload).digest("base64url");
    return `nx1.${payload}.${sig}`;
  }
  verify(token: string): { sub: string; exp: number } | null {
    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== "nx1") return null;
    const expected = createHash("sha256").update(this.secret).update(parts[1]).digest("base64url");
    const a = Buffer.from(expected), b = Buffer.from(parts[2]);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    try {
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString());
      if (typeof payload.exp !== "number" || payload.exp < Date.now()) return null;
      return payload;
    } catch { return null; }
  }
}

/* ============================== rate limiting ============================== */
export class RateLimiter {
  private buckets = new Map<string, { tokens: number; last: number }>();
  constructor(private capacity: number, private refillPerSec: number) {}
  allow(key: string): boolean {
    const now = Date.now();
    const b = this.buckets.get(key) ?? { tokens: this.capacity, last: now };
    b.tokens = Math.min(this.capacity, b.tokens + ((now - b.last) / 1000) * this.refillPerSec);
    b.last = now;
    const ok = b.tokens >= 1;
    if (ok) b.tokens -= 1;
    this.buckets.set(key, b);
    return ok;
  }
}

/* ============================== helpers ============================== */
const hashPassword = (pw: string, salt: string) => scryptSync(pw, salt, 32).toString("hex");
export function newPairCode(): string {
  // 8 chars, Crockford-ish alphabet without ambiguous glyphs
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = randomBytes(8);
  return [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
}

interface Session {
  ws: WebSocket;
  accountId: string | null;
  deviceId: string | null;
  authed: boolean;
  challenge: string;
  lastAiTarget?: string;
}

/* ============================== server ============================== */
export class NexusServer {
  private http!: Server;
  private wss!: WebSocketServer;
  private sessions = new Map<WebSocket, Session>();
  private byDevice = new Map<string, Set<Session>>();
  private authLimiter = new RateLimiter(20, 0.5);
  private generalLimiter = new RateLimiter(240, 8);
  port = 0;

  constructor(
    private storage: Storage = new MemoryStorage(),
    private tokens = new TokenService(randomBytes(32)),
    private log: (msg: string) => void = () => {},
  ) {}

  async start(port = 0): Promise<number> {
    this.http = createServer((req, res) => this.handleHttp(req, res));
    this.wss = new WebSocketServer({ server: this.http, path: "/ws" });
    this.wss.on("connection", (ws, req) => this.handleWs(ws, req));
    await new Promise<void>((resolve) => this.http.listen(port, "0.0.0.0", resolve));
    const addr = this.http.address();
    this.port = typeof addr === "object" && addr ? addr.port : port;
    return this.port;
  }

  async stop() {
    for (const ws of this.sessions.keys()) ws.close();
    await new Promise<void>((resolve) => this.wss.close(() => resolve()));
    await new Promise<void>((resolve) => this.http.close(() => resolve()));
  }

  /* ----------------------------- REST ----------------------------- */
  private json(res: import("node:http").ServerResponse, status: number, body: unknown) {
    const data = JSON.stringify(body);
    res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
    res.end(data);
  }

  private async handleHttp(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) {
    const ip = req.socket.remoteAddress ?? "unknown";
    if (!this.generalLimiter.allow(`http:${ip}`)) return this.json(res, 429, { error: "rate_limited" });
    const url = new URL(req.url ?? "/", "http://local");
    try {
      if (req.method === "GET" && url.pathname === "/health") return this.json(res, 200, { ok: true, ts: Date.now() });

      if (req.method === "POST" && url.pathname === "/api/register") {
        if (!this.authLimiter.allow(`register:${ip}`)) return this.json(res, 429, { error: "rate_limited" });
        const body = z.object({ email: z.string().email(), password: z.string().min(8) }).parse(await readBody(req));
        if (await this.storage.findUserByEmail(body.email)) return this.json(res, 409, { error: "email_in_use" });
        const salt = randomBytes(16).toString("hex");
        const user: User = { id: randomUUID(), email: body.email, passwordHash: `${salt}:${hashPassword(body.password, salt)}`, createdAt: Date.now() };
        await this.storage.createUser(user);
        await this.audit("account.register", user.id, "-", {});
        return this.json(res, 201, { accountId: user.id, token: this.tokens.issue(user.id) });
      }

      if (req.method === "POST" && url.pathname === "/api/login") {
        if (!this.authLimiter.allow(`login:${ip}`)) return this.json(res, 429, { error: "rate_limited" });
        const body = z.object({ email: z.string().email(), password: z.string() }).parse(await readBody(req));
        const user = await this.storage.findUserByEmail(body.email);
        const [salt, hash] = (user?.passwordHash ?? ":").split(":");
        const ok = user && timingSafeEqual(Buffer.from(hash), Buffer.from(hashPassword(body.password, salt)));
        if (!ok) return this.json(res, 401, { error: "invalid_credentials" });
        await this.audit("account.login", user!.id, "-", {});
        return this.json(res, 200, { accountId: user!.id, token: this.tokens.issue(user!.id) });
      }

      if (url.pathname.startsWith("/api/devices")) {
        const auth = this.tokens.verify((req.headers.authorization ?? "").replace("Bearer ", ""));
        if (!auth) return this.json(res, 401, { error: "unauthorized" });
        if (req.method === "GET") {
          const devices = await this.storage.listDevices(auth.sub);
          return this.json(res, 200, { devices: devices.map((d) => ({ deviceId: d.deviceId, name: d.name, platform: d.platform, paired: d.paired, revoked: d.revoked, lastSeen: d.lastSeen })) });
        }
        if (req.method === "POST" && url.pathname === "/api/devices/pair-code") {
          const body = z.object({ ttlSec: z.number().int().min(60).max(900).default(300) }).parse(await readBody(req));
          const code = newPairCode();
          await this.storage.putPairCode({ code, accountId: auth.sub, expiresAt: Date.now() + body.ttlSec * 1000, used: false });
          await this.audit("pair.create", auth.sub, code, {});
          return this.json(res, 201, { code, expiresAt: Date.now() + body.ttlSec * 1000 });
        }
        if (req.method === "POST" && url.pathname === "/api/devices/revoke") {
          const body = z.object({ deviceId: z.string() }).parse(await readBody(req));
          const dev = await this.storage.getDevice(body.deviceId);
          if (!dev || dev.accountId !== auth.sub) return this.json(res, 404, { error: "not_found" });
          dev.revoked = true; dev.paired = false;
          await this.storage.putDevice(dev);
          this.kickDevice(body.deviceId);
          await this.audit("device.revoke", auth.sub, body.deviceId, {});
          return this.json(res, 200, { ok: true });
        }
      }

      if (req.method === "GET" && url.pathname === "/api/audit") {
        const auth = this.tokens.verify((req.headers.authorization ?? "").replace("Bearer ", ""));
        if (!auth) return this.json(res, 401, { error: "unauthorized" });
        return this.json(res, 200, { entries: await this.storage.listAudit(200) });
      }

      return this.json(res, 404, { error: "not_found" });
    } catch (err) {
      if (err instanceof z.ZodError) return this.json(res, 400, { error: "bad_request", details: err.issues });
      this.log(`http error: ${String(err)}`);
      return this.json(res, 500, { error: "internal" });
    }
  }

  /* ----------------------------- WS ----------------------------- */
  private handleWs(ws: WebSocket, req: IncomingMessage) {
    const ip = req.socket.remoteAddress ?? "unknown";
    const session: Session = { ws, accountId: null, deviceId: null, authed: false, challenge: randomBytes(24).toString("hex") };
    this.sessions.set(ws, session);

    ws.on("message", (data, isBinary) => {
      if (!this.generalLimiter.allow(`ws:${ip}`)) return this.send(session, "error", { code: "rate_limited", message: "too many messages" });
      if (isBinary) return this.handleBinary(session, data as Buffer);
      try {
      const env = Envelope.parse(JSON.parse(data.toString()));
      void this.handleControl(session, env).catch((err) => {
        this.log(`control error: ${String(err)}`);
        this.send(session, "error", { code: "bad_message", message: err instanceof z.ZodError ? JSON.stringify(err.issues) : "handler failure" });
      });
      } catch {
        this.send(session, "error", { code: "bad_message", message: "invalid envelope" });
      }
    });

    ws.on("close", () => {
      if (session.deviceId) {
        const set = this.byDevice.get(session.deviceId);
        set?.delete(session);
        if (set && set.size === 0) {
          this.byDevice.delete(session.deviceId);
          void this.broadcastStatus(session.deviceId, false);
        }
      }
      for (const [id, route] of this.relayRoutes) {
        if (route.from === session) route.from = null as unknown as Session;
        if (route.to === session) route.to = null;
      }
      this.sessions.delete(ws);
    });

    this.send(session, "challenge", { nonce: session.challenge });
  }

  private send(session: Session, type: string, payload: Record<string, unknown>) {
    if (session.ws.readyState === WebSocket.OPEN) {
      session.ws.send(JSON.stringify(envelope(type, payload, randomUUID())));
    }
  }

  private async handleControl(session: Session, env: Envelope) {
    const P = MESSAGES_VALIDATORS[env.type];
    if (!P) return this.send(session, "error", { code: "unknown_type", message: env.type });
    const payload = P.parse(env.payload);

    switch (env.type) {
      case "ping": return this.send(session, "pong", {});
      case "hello": return; // challenge already sent

      case "auth.device": {
        const token = this.tokens.verify(payload.accountToken);
        if (!token) return this.send(session, "auth.error", { reason: "invalid_token" });
        if (!verifyNonce(payload.publicKeyPem, session.challenge, payload.signatureB64)) {
          await this.audit("auth.bad_signature", token.sub, payload.deviceId, {});
          return this.send(session, "auth.error", { reason: "bad_signature" });
        }
        let dev = await this.storage.getDevice(payload.deviceId);
        if (dev && dev.revoked) {
          await this.audit("auth.revoked_blocked", token.sub, payload.deviceId, {});
          return this.send(session, "auth.error", { reason: "device_revoked" });
        }
        if (!dev) {
          dev = { deviceId: payload.deviceId, accountId: token.sub, publicKeyPem: payload.publicKeyPem, name: payload.name, platform: "unknown", paired: false, revoked: false, lastSeen: Date.now() };
          await this.storage.putDevice(dev);
        }
        dev.lastSeen = Date.now();
        dev.publicKeyPem = payload.publicKeyPem;
        await this.storage.putDevice(dev);
        session.accountId = token.sub;
        session.deviceId = payload.deviceId;
        session.authed = true;
        if (!this.byDevice.has(payload.deviceId)) this.byDevice.set(payload.deviceId, new Set());
        this.byDevice.get(payload.deviceId)!.add(session);
        await this.audit("device.auth", token.sub, payload.deviceId, {});
        this.send(session, "auth.ok", { deviceId: payload.deviceId, accountId: token.sub, sessionId: randomUUID() });
        return this.broadcastStatus(payload.deviceId, true);
      }

      case "device.register": {
        if (!session.authed || !session.accountId || !session.deviceId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const dev = (await this.storage.getDevice(session.deviceId))!;
        dev.name = payload.name; dev.platform = payload.platform; dev.publicKeyPem = payload.publicKeyPem;
        await this.storage.putDevice(dev);
        await this.audit("device.register", session.accountId, dev.deviceId, { platform: payload.platform });
        return;
      }

      case "device.list": {
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const devices = await this.storage.listDevices(session.accountId);
        return this.send(session, "device.list.result", {
          devices: devices.map((d) => ({ deviceId: d.deviceId, name: d.name, platform: d.platform, paired: d.paired && !d.revoked, online: this.byDevice.has(d.deviceId), lastSeen: d.lastSeen, publicKeyPem: d.publicKeyPem })),
        });
      }

      case "pair.create": {
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const code = newPairCode();
        await this.storage.putPairCode({ code, accountId: session.accountId, expiresAt: Date.now() + payload.ttlSec * 1000, used: false });
        await this.audit("pair.create", session.accountId, code, {});
        return this.send(session, "pair.created", { code, expiresAt: Date.now() + payload.ttlSec * 1000 });
      }

      case "pair.claim": {
        if (!session.authed || !session.accountId || !session.deviceId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const pc = await this.storage.getPairCode(payload.code);
        if (!pc || pc.used || pc.expiresAt < Date.now()) {
          await this.audit("pair.invalid", session.accountId, session.deviceId, {});
          return this.send(session, "error", { code: "pair_invalid", message: "code invalid, used, or expired" });
        }
        pc.used = true;
        await this.storage.putPairCode(pc);
        const dev = (await this.storage.getDevice(session.deviceId))!;
        dev.paired = true; dev.accountId = pc.accountId; dev.revoked = false;
        await this.storage.putDevice(dev);
        await this.audit("pair.ok", pc.accountId, dev.deviceId, {});
        // notify every session of the account
        for (const s of this.sessions.values()) {
          if (s.accountId === pc.accountId) this.send(s, "pair.ok", { deviceId: dev.deviceId, accountId: pc.accountId });
        }
        return;
      }

      case "device.revoke": {
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const dev = await this.storage.getDevice(payload.deviceId);
        if (!dev || dev.accountId !== session.accountId) return this.send(session, "error", { code: "not_found", message: "device not found" });
        dev.revoked = true; dev.paired = false;
        await this.storage.putDevice(dev);
        this.kickDevice(payload.deviceId);
        await this.audit("device.revoke", session.accountId, payload.deviceId, {});
        return this.send(session, "device.revoked", { deviceId: payload.deviceId });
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
        const gate = await this.gateDeviceTraffic(session, payload.to as string);
        if (gate) return this.send(session, "error", gate);
        const kind = env.type === "signal.offer" ? "offer" : env.type === "signal.answer" ? "answer" : env.type === "signal.ice" ? "ice" : null;
        const target = { ...payload, from: session.deviceId };
        if (kind) {
          return this.sendTo(payload.to as string, "signal.inbound", { from: session.deviceId, kind, sdp: String((payload as { sdp?: string }).sdp ?? (payload as { candidate?: string }).candidate ?? ""), candidate: (payload as { candidate?: string }).candidate, mid: (payload as { mid?: string | null }).mid ?? null });
        }
        // file transfers pre-bind the binary relay to their transferId
        if ((env.type === "file.get" || env.type === "file.put") && typeof (payload as { transferId?: string }).transferId === "string") {
          this.registerRelay((payload as { transferId: string }).transferId, session, payload.to as string);
        }
        return this.sendTo(payload.to as string, env.type, target);
      }

      case "file.list.result":
      case "file.progress":
      case "hw.state":
      case "notify.event":
      case "tool.result": {
        // responses flow back to every session of the requesting account (v0.1 fan-out)
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        for (const s of this.sessions.values()) if (s.accountId === session.accountId && s !== session) this.send(s, env.type, { ...payload, from: session.deviceId });
        return;
      }

      case "ai.command": {
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        session.lastAiTarget = payload.targetDeviceId;
        const plan = parseIntent(payload.text);
        const policy = TOOL_POLICY[plan.tool];
        const requestId = randomUUID();
        const needsConfirm = policy ? policy.requiresConfirmation : true;
        this.send(session, "ai.plan", {
          requestId, tool: plan.tool, args: plan.args,
          requiresConfirmation: needsConfirm,
          confirmToken: needsConfirm ? null : null,
          explanation: plan.explanation,
        });
        if (needsConfirm) {
          const token = randomBytes(16).toString("hex");
          this.pendingConfirm.set(token, { requestId, tool: plan.tool, args: plan.args, accountId: session.accountId, deviceId: payload.targetDeviceId, issued: Date.now() });
          return this.send(session, "ai.confirm_required", { requestId, confirmToken: token, action: `${plan.tool} ${JSON.stringify(plan.args)}` });
        }
        return this.dispatchTool(session, requestId, plan.tool, plan.args, payload.targetDeviceId);
      }

      case "ai.execute": {
        if (!session.accountId) return this.send(session, "error", { code: "unauthorized", message: "auth first" });
        const policy = TOOL_POLICY[payload.tool];
        if (policy?.requiresConfirmation) {
          const pending = payload.confirmToken ? this.pendingConfirm.get(payload.confirmToken) : null;
          if (!pending || pending.accountId !== session.accountId || pending.tool !== payload.tool) {
            await this.audit("ai.confirm_denied", session.accountId, payload.tool, {});
            return this.send(session, "error", { code: "confirmation_required", message: "this action requires a valid confirm token" });
          }
          this.pendingConfirm.delete(payload.confirmToken!);
        }
        return this.dispatchTool(session, payload.requestId, payload.tool, payload.args, payload.targetDeviceId ?? session.lastAiTarget ?? "");
      }

      default:
        return this.send(session, "error", { code: "unhandled", message: env.type });
    }
  }

  private pendingConfirm = new Map<string, { requestId: string; tool: string; args: Record<string, unknown>; accountId: string; deviceId: string; issued: number }>();

  private async dispatchTool(session: Session, requestId: string, tool: string, args: Record<string, unknown>, targetDevice: string) {
    const gate = await this.gateDeviceTraffic(session, targetDevice);
    if (gate) return this.send(session, "error", gate);
    await this.audit("ai.tool_dispatch", session.accountId ?? "-", targetDevice, { tool });
    return this.sendTo(targetDevice, "tool.invoke", { requestId, tool, args });
  }

  /** Pairing + revocation enforcement for all device-directed traffic. */
  private async gateDeviceTraffic(session: Session, to: string): Promise<{ code: string; message: string } | null> {
    if (!session.authed || !session.accountId || !session.deviceId) return { code: "unauthorized", message: "auth first" };
    const dev = await this.storage.getDevice(to);
    if (!dev || dev.revoked) return { code: "device_unavailable", message: "target device not found or revoked" };
    if (!dev.paired) return { code: "not_paired", message: "devices must be paired before signalling" };
    return null;
  }

  private sendTo(deviceId: string, type: string, payload: Record<string, unknown>) {
    const set = this.byDevice.get(deviceId);
    if (!set || set.size === 0) return;
    for (const s of set) this.send(s, type, payload);
  }

  private kickDevice(deviceId: string) {
    const set = this.byDevice.get(deviceId);
    if (!set) return;
    for (const s of set) {
      this.send(s, "device.revoked", { deviceId });
      s.ws.close(4001, "device revoked");
    }
  }

  private async broadcastStatus(deviceId: string, online: boolean) {
    const dev = await this.storage.getDevice(deviceId);
    if (!dev) return;
    for (const s of this.sessions.values()) if (s.accountId === dev.accountId) this.send(s, "device.status", { deviceId, online });
  }

  /* ----------------------------- relay (binary, E2E sealed) ----------------------------- */
  private relayRoutes = new Map<string, { from: Session; to: Session | null; toDevice: string | null }>();

  /** Called when file.get / file.put control messages route — pre-binds the byte relay. */
  private registerRelay(transferId: string, from: Session, toDevice: string) {
    this.relayRoutes.set(transferId, { from, to: null, toDevice });
  }

  private handleBinary(session: Session, buf: Buffer) {
    if (!session.authed || !session.deviceId) return;
    const frame = decodeFrame(new Uint8Array(buf));
    let route = this.relayRoutes.get(frame.sessionId);
    if (!route) {
      route = { from: session, to: null, toDevice: null };
      this.relayRoutes.set(frame.sessionId, route);
    }
    if (route.from !== session && !route.to) route.to = session;
    let peer: Session | null = route.from === session ? route.to : route.from;
    if (!peer && route.toDevice) {
      const set = this.byDevice.get(route.toDevice);
      peer = set && set.size > 0 ? [...set][0] : null;
      if (route.from === session) route.to = peer;
    }
    if (peer && peer.ws.readyState === WebSocket.OPEN) {
      peer.ws.send(encodeFrame(frame.sessionId, frame.seq, frame.flags, frame.body));
    }
    if (frame.flags & 0x0001) this.relayRoutes.delete(frame.sessionId); // FIN
  }

  private async audit(action: string, actor: string, target: string, meta: unknown) {
    await this.storage.appendAudit({ id: randomUUID(), at: Date.now(), action, actor, target, meta });
    this.log(`audit ${action} ${actor} -> ${target}`);
  }

  /** test hook */
  getAudit() { return (this.storage as MemoryStorage).audit; }
}

/* ---- validator map: shared schema + routing target where needed ---- */
import { MESSAGES } from "@arx/shared-protocol";
const TARGETS = ["signal.offer", "signal.answer", "signal.ice", "input.event", "stream.control", "file.list", "file.get", "file.put", "hw.request", "notify.sync", "tool.invoke"];
const MESSAGES_VALIDATORS: Record<string, z.ZodType> = Object.fromEntries(
  Object.entries(MESSAGES).map(([type, schema]) => [
    type,
    TARGETS.includes(type)
      ? z.intersection(schema as unknown as z.ZodType, z.object({ to: z.string() }))
      : type === "ai.execute"
        ? z.intersection(schema as unknown as z.ZodType, z.object({ targetDeviceId: z.string().optional() }))
        : type === "ai.command"
          ? z.intersection(schema as unknown as z.ZodType, z.object({ targetDeviceId: z.string() }))
          : (schema as unknown as z.ZodType),
  ]),
);

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return JSON.parse(Buffer.concat(chunks).toString() || "{}");
}

// device IDs are derived from the public key: stable, collision-resistant, non-sequential
export const deviceIdFromPublicKey = (pem: string) => createHash("sha256").update(pem).digest("hex").slice(0, 32);
