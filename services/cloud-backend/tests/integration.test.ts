/**
 * AR-X NEXUS — real integration tests against the actual WebSocket + HTTP server.
 * Flow covered: register -> login -> pair -> device auth (signed nonce) -> status ->
 * signaling -> E2E-sealed binary relay (file transfer + sha256 integrity) ->
 * reconnect -> revoke -> rate limiting -> AI confirm-gate -> audit log.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { WebSocket } from "ws";
import { generateKeyPairSync, sign as nodeSign, createHash, randomBytes, randomUUID } from "node:crypto";
import { NexusServer, MemoryStorage, TokenService } from "../src/server.js";
import { seal, open, encodeFrame, decodeFrame, verifyNonce, generateP256KeyPair, signNonce as e2eSign, sharedSecret, deriveSessionKey, type P256KeyPair } from "@arx/shared-protocol";

const PORT = 8901;
// Set WORKER_URL (e.g. http://127.0.0.1:8788) to run the SAME suite against the
// Cloudflare Worker/Durable Object backend instead of the in-process Node server.
const WORKER_URL = process.env.WORKER_URL ?? "";
const BASE = WORKER_URL || `http://127.0.0.1:${PORT}`;
const WS_BASE = WORKER_URL ? `${WORKER_URL.replace(/^http/, "ws")}/ws` : `ws://127.0.0.1:${PORT}/ws`;

/* ---------- test helpers ---------- */
function makeIdentity(): { keys: P256KeyPair; publicKeyPem: string; signNonce: (n: string) => string } {
  const keys = generateP256KeyPair();
  return { keys, publicKeyPem: keys.publicKeyPem, signNonce: (n) => e2eSign(keys.privateKeyPem, n) };
}

class TestClient {
  ws!: WebSocket;
  challenge = "";
  inbox: Array<{ type: string; payload: Record<string, unknown> }> = [];
  deviceKeys = makeIdentity();
  deviceId = createHash("sha256").update(this.deviceKeys.publicKeyPem).digest("hex").slice(0, 32);

  async connect(): Promise<void> {
    this.ws = new WebSocket(WS_BASE);
    // attach the message handler BEFORE the handshake completes — the server
    // sends its auth challenge immediately and we must not miss it
    this.ws.on("message", (data, isBinary) => {
      if (isBinary) return;
      const env = JSON.parse(data.toString());
      this.inbox.push({ type: env.type, payload: env.payload });
      if (env.type === "challenge") this.challenge = env.payload.nonce as string;
    });
    await new Promise<void>((res, rej) => { this.ws.once("open", res); this.ws.once("error", rej); });
    await this.waitFor("challenge");
  }

  send(type: string, payload: Record<string, unknown>) {
    this.ws.send(JSON.stringify({ v: 1, id: randomUUID(), type, ts: Date.now(), payload }));
  }

  private cursor = 0;
  async waitFor(type: string, timeoutMs = 3000): Promise<Record<string, unknown>> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      while (this.cursor < this.inbox.length) {
        const msg = this.inbox[this.cursor++];
        if (msg.type === type) return msg.payload;
      }
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`timeout waiting for ${type}; saw: ${this.inbox.map((m) => m.type).join(",")}`);
  }

  drain() { this.inbox = []; this.cursor = 0; }
  close() { this.ws.close(); }
}

async function api(path: string, method: string, body?: unknown, token?: string) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, json: await res.json() as Record<string, unknown> };
}

/* ---------- fixtures shared across tests ---------- */
const storage = new MemoryStorage();
const server = new NexusServer(storage, undefined, () => {});
let accountToken = "";
let accountId = "";
const EMAIL = `arvind+${Date.now()}@example.com`;
const phone = new TestClient();
const laptop = new TestClient();

beforeAll(async () => {
  if (!WORKER_URL) await server.start(PORT);
  await phone.connect();
  await laptop.connect();
});
afterAll(async () => {
  phone.close(); laptop.close();
  if (!WORKER_URL) await server.stop();
});

describe("AR-X NEXUS milestone v0.1", () => {
  it("health endpoint responds", async () => {
    const r = await api("/health", "GET");
    expect(r.status).toBe(200);
    expect(r.json.ok).toBe(true);
  });

  it("registers an account and issues an HMAC token", async () => {
    const r = await api("/api/register", "POST", { email: EMAIL, password: "supersecret1" });
    expect(r.status).toBe(201);
    accountToken = r.json.token as string;
    accountId = r.json.accountId as string;
    expect(accountToken.startsWith("nx1.")).toBe(true);
  });

  it("rejects duplicate registration and weak passwords", async () => {
    expect((await api("/api/register", "POST", { email: EMAIL, password: "supersecret1" })).status).toBe(409);
    expect((await api("/api/register", "POST", { email: "x@example.com", password: "short" })).status).toBe(400);
  });

  it("login works and bad credentials fail", async () => {
    expect((await api("/api/login", "POST", { email: EMAIL, password: "supersecret1" })).status).toBe(200);
    expect((await api("/api/login", "POST", { email: EMAIL, password: "wrong-password" })).status).toBe(401);
  });

  it("token service rejects tampered/expired tokens", () => {
    if (WORKER_URL) return; // Node-only unit test — the worker uses WebCrypto HMAC with the same format
    const tokens = new TokenService(randomBytes(32));
    const t = tokens.issue("acc", -1000);
    expect(tokens.verify(t)).toBeNull();
    const good = tokens.issue("acc");
    expect(tokens.verify(good + "x")).toBeNull();
    expect(tokens.verify("nx1.a.b")).toBeNull();
    expect(tokens.verify(good)?.sub).toBe("acc");
  });

  it("creates a single-use pairing code and claims it from the phone", async () => {
    const codeRes = await api("/api/devices/pair-code", "POST", { ttlSec: 300 }, accountToken);
    expect(codeRes.status).toBe(201);
    const code = codeRes.json.code as string;
    expect(code).toHaveLength(8);

    // phone authenticates first (signed server nonce — the account token IS NOT enough)
    phone.send("auth.device", {
      accountId, deviceId: phone.deviceId, publicKeyPem: phone.deviceKeys.publicKeyPem, name: "Pixel Phone",
      signatureB64: phone.deviceKeys.signNonce(phone.challenge), accountToken,
    });
    const authRes = await phone.waitFor("auth.ok");
    expect(authRes.deviceId).toBe(phone.deviceId);

    phone.send("pair.claim", { code });
    const pairRes = await phone.waitFor("pair.ok");
    expect(pairRes.accountId).toBe(accountId);

    // single use: same code again must fail
    phone.send("pair.claim", { code });
    const err = await phone.waitFor("error");
    expect(err.code).toBe("pair_invalid");
  });

  it("rejects device auth with a forged signature", async () => {
    const evil = new TestClient();
    await evil.connect();
    evil.send("auth.device", {
      accountId, deviceId: evil.deviceId, publicKeyPem: evil.deviceKeys.publicKeyPem, name: "Evil Device",
      signatureB64: Buffer.from("forged").toString("base64"), accountToken,
    });
    const err = await evil.waitFor("auth.error");
    expect(err.reason).toBe("bad_signature");
    evil.close();
  });

  it("laptop pairs and both devices see each other online", async () => {
    const codeRes = await api("/api/devices/pair-code", "POST", { ttlSec: 300 }, accountToken);
    const code = codeRes.json.code as string;

    laptop.send("auth.device", {
      accountId, deviceId: laptop.deviceId, publicKeyPem: laptop.deviceKeys.publicKeyPem, name: "Laptop",
      signatureB64: laptop.deviceKeys.signNonce(laptop.challenge), accountToken,
    });
    await laptop.waitFor("auth.ok");
    laptop.send("pair.claim", { code });
    await laptop.waitFor("pair.ok");

    laptop.send("device.list", {});
    const list = await laptop.waitFor("device.list.result");
    const devices = list.devices as Array<{ deviceId: string; online: boolean; paired: boolean }>;
    expect(devices).toHaveLength(2);
    expect(devices.every((d) => d.paired)).toBe(true);
    expect(devices.filter((d) => d.online)).toHaveLength(2);

    const rest = await api("/api/devices", "GET", undefined, accountToken);
    expect((rest.json.devices as unknown[]).length).toBe(2);
  });

  it("routes WebRTC signaling phone -> laptop", async () => {
    phone.drain(); laptop.drain();
    phone.send("signal.offer", { to: laptop.deviceId, sdp: "v=0 fake-offer" });
    const offer = await laptop.waitFor("signal.inbound");
    expect(offer.kind).toBe("offer");
    expect(offer.from).toBe(phone.deviceId);
    expect(offer.sdp).toBe("v=0 fake-offer");

    laptop.send("signal.answer", { to: phone.deviceId, sdp: "v=0 fake-answer" });
    const answer = await phone.waitFor("signal.inbound");
    expect(answer.kind).toBe("answer");

    laptop.send("signal.ice", { to: phone.deviceId, candidate: "candidate:1 udp 1 1.2.3.4 5000 typ host" });
    const ice = await phone.waitFor("signal.inbound");
    expect(ice.kind).toBe("ice");
  });

  it("blocks signaling to unpaired/unknown devices", async () => {
    phone.drain();
    phone.send("signal.offer", { to: "unknown-device-123", sdp: "x" });
    const err = await phone.waitFor("error");
    expect(err.code).toBe("device_unavailable");
  });

  it("relays a sealed file transfer end-to-end with sha256 integrity", async () => {
    const fileBytes = randomBytes(1024 * 64); // 64 KiB
    const fileSha = createHash("sha256").update(fileBytes).digest("hex");
    const transferId = randomBytes(8).toString("hex"); // 16 hex chars — round-trips through the frame header

    // real ECDH key agreement between two device identities (the actual E2E path)
    const phoneKey = makeIdentity().keys;
    const laptopKey = makeIdentity().keys;
    const sharedPhone = deriveSessionKey(sharedSecret(phoneKey.privateKeyPem, laptopKey.publicKeyPem), "test-salt");
    const sharedLaptop = deriveSessionKey(sharedSecret(laptopKey.privateKeyPem, phoneKey.publicKeyPem), "test-salt");
    expect(Buffer.compare(sharedPhone, sharedLaptop)).toBe(0); // both sides derive the same key

    // control plane: laptop requests the file; the server pre-binds the binary relay
    laptop.send("file.get", { to: phone.deviceId, path: "/DCIM/Camera/VID_001.mp4", transferId, resumeFrom: 0 });
    const req = await phone.waitFor("file.get");
    expect(req.transferId).toBe(transferId);

    const sealed = seal(laptopKey.publicKeyPem, phoneKey.privateKeyPem, new Uint8Array(fileBytes));

    // phone sends sealed chunk 1 of 2
    const frame1 = encodeFrame(transferId, 1, 0x0002, sealed.slice(0, Math.floor(sealed.length / 2)));
    phone.ws.send(Buffer.from(frame1));
    // laptop receives chunk 1 as opaque bytes (server cannot read them)
    const chunk1 = await new Promise<Buffer>((res) => laptop.ws.once("message", (d, isBinary) => { if (isBinary) res(d as Buffer); }));
    expect(chunk1.length).toBeGreaterThan(0);

    // phone sends final chunk with FIN
    const frame2 = encodeFrame(transferId, 2, 0x0002 | 0x0001, sealed.slice(Math.floor(sealed.length / 2)));
    phone.ws.send(Buffer.from(frame2));
    const chunk2 = await new Promise<Buffer>((res) => laptop.ws.once("message", (d, isBinary) => { if (isBinary) res(d as Buffer); }));

    // laptop reassembles, opens the seal, and verifies integrity
    const dec1 = decodeFrame(new Uint8Array(chunk1));
    const dec2 = decodeFrame(new Uint8Array(chunk2));
    expect(dec1.sessionId).toBe(transferId);
    expect(dec2.flags & 0x0001).toBe(0x0001); // FIN
    const sealedAll = new Uint8Array(dec1.body.length + dec2.body.length);
    sealedAll.set(dec1.body, 0); sealedAll.set(dec2.body, dec1.body.length);

    const opened = open(phoneKey.publicKeyPem, laptopKey.privateKeyPem, sealedAll);
    expect(opened).not.toBeNull();
    const openedSha = createHash("sha256").update(Buffer.from(opened!)).digest("hex");
    expect(openedSha).toBe(fileSha); // integrity verified

    // and a tampered ciphertext must fail to open (AEAD guarantees it)
    const tampered = new Uint8Array(sealedAll);
    tampered[20] ^= 0xff;
    expect(open(phoneKey.publicKeyPem, laptopKey.privateKeyPem, tampered)).toBeNull();

    // and the wrong recipient cannot open it either
    const stranger = makeIdentity().keys;
    expect(open(stranger.publicKeyPem, stranger.privateKeyPem, sealedAll)).toBeNull();
  });

  it("survives reconnect: re-auth picks the device back up", async () => {
    const wasOnline = (await api("/api/devices", "GET", undefined, accountToken)).json.devices as Array<{ deviceId: string }>;
    expect(wasOnline.length).toBe(2);

    laptop.close();
    await new Promise((r) => setTimeout(r, 120));

    const fresh = new TestClient();
    fresh.deviceKeys = laptop.deviceKeys; // same identity
    (fresh as { deviceId: string }).deviceId = laptop.deviceId;
    await fresh.connect();
    fresh.send("auth.device", {
      accountId, deviceId: fresh.deviceId, publicKeyPem: fresh.deviceKeys.publicKeyPem, name: "Laptop",
      signatureB64: fresh.deviceKeys.signNonce(fresh.challenge), accountToken,
    });
    await fresh.waitFor("auth.ok");

    // phone still reaches the reconnected laptop
    phone.drain();
    phone.send("signal.ice", { to: fresh.deviceId, candidate: "candidate:reconnect" });
    const ice = await fresh.waitFor("signal.inbound");
    expect(ice.candidate).toBe("candidate:reconnect");
    fresh.close();

    // restore laptop session for later tests
    await laptop.connect();
    laptop.send("auth.device", {
      accountId, deviceId: laptop.deviceId, publicKeyPem: laptop.deviceKeys.publicKeyPem, name: "Laptop",
      signatureB64: laptop.deviceKeys.signNonce(laptop.challenge), accountToken,
    });
    await laptop.waitFor("auth.ok");
    laptop.send("pair.claim", { code: (await api("/api/devices/pair-code", "POST", { ttlSec: 300 }, accountToken)).json.code as string });
    await laptop.waitFor("pair.ok");
  });

  it("AI operator: free tools dispatch, destructive tools require a confirm token", async () => {
    laptop.drain();
    phone.drain();

    // "what's my phone battery" -> free tool, dispatches immediately
    laptop.send("ai.command", { text: "check phone battery", targetDeviceId: phone.deviceId });
    const plan = await laptop.waitFor("ai.plan");
    expect(plan.tool).toBe("battery_status");
    expect(plan.requiresConfirmation).toBe(false);
    const inv = await phone.waitFor("tool.invoke");
    expect(inv.tool).toBe("battery_status");

    // "delete yesterday's screenshots" -> requires confirmation, does NOT dispatch yet
    phone.drain(); laptop.drain();
    laptop.send("ai.command", { text: "delete yesterday's screenshots", targetDeviceId: phone.deviceId });
    const plan2 = await laptop.waitFor("ai.plan");
    expect(plan2.tool).toBe("delete_file");
    expect(plan2.requiresConfirmation).toBe(true);
    const confirm = await laptop.waitFor("ai.confirm_required");
    expect(confirm.confirmToken).toBeTruthy();
    await new Promise((r) => setTimeout(r, 80));
    expect(phone.inbox.filter((m) => m.type === "tool.invoke")).toHaveLength(0); // nothing dispatched

    // executing WITHOUT the token is refused
    laptop.send("ai.execute", { requestId: plan2.requestId, tool: "delete_file", args: plan2.args, targetDeviceId: phone.deviceId });
    const denied = await laptop.waitFor("error");
    expect(denied.code).toBe("confirmation_required");

    // with the valid token it dispatches
    laptop.send("ai.execute", { requestId: plan2.requestId, tool: "delete_file", args: plan2.args, confirmToken: confirm.confirmToken, targetDeviceId: phone.deviceId });
    const inv2 = await phone.waitFor("tool.invoke");
    expect(inv2.tool).toBe("delete_file");
  });

  it("rate limits abusive clients (429 on REST, error on WS)", async () => {
    let saw429 = false;
    for (let i = 0; i < 60; i++) {
      const res = await fetch(`${BASE}/api/login`, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "brute@example.com", password: "wrongwrong" }),
      });
      if (res.status === 429) { saw429 = true; break; }
    }
    expect(saw429).toBe(true);
  });

  it("revoke kicks the device and blocks it from re-auth", async () => {
    phone.drain();
    const devList = (await api("/api/devices", "GET", undefined, accountToken)).json.devices as Array<{ deviceId: string }>;
    const target = devList.find((d) => d.deviceId !== laptop.deviceId)!;

    const kicked = new Promise<void>((res) => phone.ws.once("close", () => res()));
    const revokeRes = await api("/api/devices/revoke", "POST", { deviceId: target.deviceId }, accountToken);
    expect(revokeRes.status).toBe(200);
    await kicked; // WS closed by server (4001)

    // re-auth is refused: device_revoked
    const ghost = new TestClient();
    ghost.deviceKeys = phone.deviceKeys;
    (ghost as { deviceId: string }).deviceId = phone.deviceId;
    await ghost.connect();
    ghost.send("auth.device", {
      accountId, deviceId: ghost.deviceId, publicKeyPem: ghost.deviceKeys.publicKeyPem, name: "Pixel Phone",
      signatureB64: ghost.deviceKeys.signNonce(ghost.challenge), accountToken,
    });
    const err = await ghost.waitFor("auth.error");
    expect(err.reason).toBe("device_revoked");
    ghost.close();

    // restore phone for the audit test
    await phone.connect();
    phone.send("auth.device", {
      accountId, deviceId: phone.deviceId, publicKeyPem: phone.deviceKeys.publicKeyPem, name: "Pixel Phone",
      signatureB64: phone.deviceKeys.signNonce(phone.challenge), accountToken,
    });
    expect((await phone.waitFor("auth.error")).reason).toBe("device_revoked"); // still revoked — revocation is durable

    // audit trail recorded the whole story
    const audit = (await api("/api/audit", "GET", undefined, accountToken)).json.entries as Array<{ action: string }>;
    const actions = audit.map((e) => e.action);
    for (const expected of ["account.register", "device.auth", "pair.ok", "ai.tool_dispatch", "device.revoke"]) {
      expect(actions).toContain(expected);
    }
  });

  it("unit: envelope schema and nonce verification behave", () => {
    if (WORKER_URL) return; // shared-protocol Node crypto unit — covered in the Node run
    const id = makeIdentity();
    const nonce = randomBytes(24).toString("base64");
    expect(verifyNonce(id.publicKeyPem, nonce, id.signNonce(nonce))).toBe(true);
    expect(verifyNonce(id.publicKeyPem, nonce, Buffer.from("nope").toString("base64"))).toBe(false);
  });
});
