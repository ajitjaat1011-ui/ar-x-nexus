/**
 * Browser/WebCrypto implementation of the AR-X identity + E2E crypto.
 * (The node:crypto implementation in shared-protocol serves the server/tests;
 * a Tauri webview has WebCrypto, not node:crypto — this mirrors the same
 * algorithms: ECDSA P-256, ECDH P-256 -> HKDF-SHA256 -> AES-256-GCM.)
 */

const PEM_WRAP = (b64: string, label: string) =>
  `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----`;
const PEM_STRIP = (pem: string) => pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");

export interface Identity {
  publicKeyPem: string;
  privateKeyPem: string;
}

function b64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(s: string): Uint8Array {
  const bin = atob(s);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export async function generateIdentity(): Promise<Identity> {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
  return { publicKeyPem: PEM_WRAP(b64(spki), "PUBLIC KEY"), privateKeyPem: PEM_WRAP(b64(pkcs8), "PRIVATE KEY") };
}

async function importPrivate(pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", unb64(PEM_STRIP(pem)) as unknown as ArrayBuffer, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
}
async function importPublic(pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", unb64(PEM_STRIP(pem)) as unknown as ArrayBuffer, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
}
async function importPublicEcdh(pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", unb64(PEM_STRIP(pem)) as unknown as ArrayBuffer, { name: "ECDH", namedCurve: "P-256" }, false, []);
}
async function importPrivateEcdh(pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", unb64(PEM_STRIP(pem)) as unknown as ArrayBuffer, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

/** ECDSA P-256 signature (DER) over the server nonce, base64. */
export async function signNonce(privateKeyPem: string, nonceB64: string): Promise<string> {
  const key = await importPrivate(privateKeyPem);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, unb64(nonceB64) as unknown as ArrayBuffer));
  return b64(p1363ToDer(sig));
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data as unknown as ArrayBuffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** ECDH P-256 -> HKDF-SHA256 (info "ar-x-nexus-e2e-v1") -> 32-byte AES key. */
async function deriveKey(myPrivatePem: string, peerPublicPem: string): Promise<CryptoKey> {
  const priv = await importPrivateEcdh(myPrivatePem);
  const pub = await importPublicEcdh(peerPublicPem);
  const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
  return crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]).then((hk) =>
    crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new TextEncoder().encode("arx-relay"), info: new TextEncoder().encode("ar-x-nexus-e2e-v1") },
      hk,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    ),
  );
}

/** seal -> nonce(12B) || tag(16B) || ciphertext — identical layout to shared-protocol e2e.ts */
export async function seal(peerPublicKeyPem: string, myPrivateKeyPem: string, plaintext: Uint8Array): Promise<Uint8Array> {
  const key = await deriveKey(myPrivateKeyPem, peerPublicKeyPem);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const full = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode("arx"), tagLength: 128 }, key, plaintext as unknown as ArrayBuffer));
  const tag = full.slice(full.length - 16), ct = full.slice(0, full.length - 16);
  const out = new Uint8Array(nonce.length + tag.length + ct.length);
  out.set(nonce, 0); out.set(tag, 12); out.set(ct, 28);
  return out;
}

/** open -> plaintext, or null on tampering / wrong recipient. */
export async function open(peerPublicKeyPem: string, myPrivateKeyPem: string, sealed: Uint8Array): Promise<Uint8Array | null> {
  try {
    const key = await deriveKey(myPrivateKeyPem, peerPublicKeyPem);
    const nonce = sealed.slice(0, 12), tag = sealed.slice(12, 28), ct = sealed.slice(28);
    const full = new Uint8Array(ct.length + tag.length);
    full.set(ct, 0); full.set(tag, ct.length);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode("arx"), tagLength: 128 }, key, full as unknown as ArrayBuffer);
    return new Uint8Array(pt);
  } catch {
    return null;
  }
}

/** ECDSA WebCrypto emits raw r||s (P1363); the wire format is DER (matches Node + Android). */
export function p1363ToDer(raw: Uint8Array): Uint8Array {
  const int = (v: Uint8Array): number[] => {
    let i = 0; while (i < v.length - 1 && v[i] === 0) i++;
    let val = Array.from(v.slice(i));
    if (val[0] & 0x80) val = [0, ...val];
    return [0x02, val.length, ...val];
  };
  const body = [...int(raw.slice(0, 32)), ...int(raw.slice(32))];
  return Uint8Array.from([0x30, body.length, ...body]);
}
