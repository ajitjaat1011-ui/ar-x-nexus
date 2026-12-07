/**
 * AR-X NEXUS — WebCrypto auth primitives (Cloudflare Workers edition).
 * Same wire formats as the Node server: `nx1.` HMAC tokens, ECDSA P-256 device
 * signatures (DER on the wire, P1363 tolerated), PBKDF2 password hashing.
 */
export const b64 = (b: ArrayBuffer | Uint8Array): string => {
  const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
  let s = "";
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s);
};
export const unb64 = (s: string): Uint8Array => {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
};

/* ---------- passwords: PBKDF2-SHA256 ---------- */
export async function hashPassword(pw: string, salt?: Uint8Array): Promise<string> {
  const s = salt ?? crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: s as unknown as ArrayBuffer, iterations: 100_000 }, key, 256);
  return `pbkdf2$100000$${b64(s)}$${b64(bits)}`;
}
export async function verifyPassword(pw: string, stored: string): Promise<boolean> {
  const [scheme, iters, saltB64, hashB64] = stored.split("$");
  if (scheme !== "pbkdf2") return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64(saltB64) as unknown as ArrayBuffer, iterations: Number(iters) }, key, 256);
  return b64(bits) === hashB64;
}

/* ---------- account tokens: HMAC-SHA256 `nx1.<payload>.<sig>` ---------- */
async function hmacKey(secret: string) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
export async function issueToken(secret: string, accountId: string, ttlMs = 24 * 3600e3): Promise<string> {
  const payload = btoa(JSON.stringify({ sub: accountId, exp: Date.now() + ttlMs }));
  const key = await hmacKey(secret);
  const sig = b64(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload)));
  return `nx1.${payload}.${sig}`;
}
export async function verifyToken(secret: string, token: string): Promise<{ sub: string; exp: number } | null> {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "nx1") return null;
  const key = await hmacKey(secret);
  const ok = await crypto.subtle.verify("HMAC", key, unb64(parts[2]) as unknown as ArrayBuffer, new TextEncoder().encode(parts[1]));
  if (!ok) return null;
  try {
    const payload = JSON.parse(atob(parts[1]));
    if (typeof payload.exp !== "number" || payload.exp < Date.now()) return null;
    return payload;
  } catch { return null; }
}

/* ---------- ECDSA P-256 signatures (DER on the wire; P1363 accepted) ---------- */
/** DER SEQUENCE(r,s) -> raw r||s 64 bytes (WebCrypto format). */
export function derToP1363(der: Uint8Array): Uint8Array | null {
  try {
    if (der[0] !== 0x30) return null;
    let i = 2 + (der[1] & 0x80 ? 1 : 0);
    const readInt = (): Uint8Array | null => {
      if (der[i++] !== 0x02) return null;
      const len = der[i++];
      let val = der.slice(i, i + len); i += len;
      if (val[0] === 0) val = val.slice(1); // strip sign byte
      const out = new Uint8Array(32);
      out.set(val.slice(Math.max(0, val.length - 32)), Math.max(0, 32 - val.length));
      return out;
    };
    const r = readInt(); const s = readInt();
    if (!r || !s) return null;
    const out = new Uint8Array(64); out.set(r, 0); out.set(s, 32);
    return out;
  } catch { return null; }
}

export async function verifyDeviceSignature(publicKeyPem: string, nonceB64: string, signatureB64: string): Promise<boolean> {
  try {
    const pemBody = publicKeyPem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const key = await crypto.subtle.importKey("spki", unb64(pemBody) as unknown as ArrayBuffer, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const rawSig = unb64(signatureB64);
    const p1363 = rawSig.length === 64 ? rawSig : derToP1363(rawSig);
    if (!p1363) { console.log("dbg: der parse failed, siglen", rawSig.length, "head", rawSig.slice(0, 4).join(",")); return false; }
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, p1363 as unknown as ArrayBuffer, unb64(nonceB64) as unknown as ArrayBuffer);
    if (!ok) console.log("dbg: verify false; msglen", unb64(nonceB64).length, "msg", nonceB64);
    return ok;
  } catch (e) { console.log("dbg: threw", String(e)); return false; }
}

export const randomId = (): string => crypto.randomUUID();
export const newPairCode = (): string => {
  const alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
};
