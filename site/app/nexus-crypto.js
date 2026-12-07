/**
 * AR-X NEXUS web crypto — browser + Node compatible (plain script / ESM).
 * Identical wire formats to packages/shared-protocol/src/e2e.ts:
 *  - ECDSA P-256 signatures sent as DER (WebCrypto emits r||s, we convert)
 *  - sealed box = nonce(12B) || tag(16B) || ciphertext  (AES-256-GCM)
 *  - key = ECDH P-256 -> HKDF-SHA256 (salt "arx-relay", info "ar-x-nexus-e2e-v1")
 */
(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.NexusCrypto = api;
})(typeof self !== "undefined" ? self : this, function () {
  const enc = new TextEncoder();

  const b64 = (b) => {
    const bytes = b instanceof Uint8Array ? b : new Uint8Array(b);
    let s = "";
    for (const x of bytes) s += String.fromCharCode(x);
    return btoa(s);
  };
  const unb64 = (s) => {
    const bin = atob(s);
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  };

  function pemToBytes(pem) {
    return unb64(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  }
  function bytesToPem(bytes, label) {
    return `-----BEGIN ${label}-----\n${b64(bytes).match(/.{1,64}/g).join("\n")}\n-----END ${label}-----`;
  }

  /** raw r||s (64B, WebCrypto) -> DER SEQUENCE(r,s) (wire format) */
  function p1363ToDer(raw) {
    const r = raw.slice(0, 32), s = raw.slice(32);
    const int = (v) => {
      let i = 0; while (i < v.length - 1 && v[i] === 0) i++;
      let val = v.slice(i);
      if (val[0] & 0x80) val = Uint8Array.from([0, ...val]);
      return Uint8Array.from([0x02, val.length, ...val]);
    };
    const body = Uint8Array.from([...int(r), ...int(s)]);
    return Uint8Array.from([0x30, body.length, ...body]);
  }

  /** DER -> raw r||s (for verification tolerance) */
  function derToP1363(der) {
    try {
      if (der[0] !== 0x30) return null;
      let i = 2 + (der[1] & 0x80 ? 1 : 0);
      const readInt = () => {
        if (der[i++] !== 0x02) return null;
        const len = der[i++];
        let val = der.slice(i, i + len); i += len;
        if (val[0] === 0) val = val.slice(1);
        const out = new Uint8Array(32);
        out.set(val.slice(Math.max(0, val.length - 32)), Math.max(0, 32 - val.length));
        return out;
      };
      const r = readInt(), s = readInt();
      if (!r || !s) return null;
      const out = new Uint8Array(64); out.set(r, 0); out.set(s, 32);
      return out;
    } catch { return null; }
  }

  async function generateIdentity() {
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);
    return { publicKeyPem: bytesToPem(new Uint8Array(spki), "PUBLIC KEY"), privateKeyPem: bytesToPem(new Uint8Array(pkcs8), "PRIVATE KEY") };
  }

  async function signNonce(privateKeyPem, nonceB64) {
    const key = await crypto.subtle.importKey("pkcs8", pemToBytes(privateKeyPem), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, unb64(nonceB64)));
    return b64(p1363ToDer(raw)); // DER on the wire — matches Node + Android verifiers
  }

  async function verifyNonceAny(publicKeyPem, nonceB64, signatureB64) {
    try {
      const key = await crypto.subtle.importKey("spki", pemToBytes(publicKeyPem), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      const sig = unb64(signatureB64);
      const p = sig.length === 64 ? sig : derToP1363(sig);
      if (!p) return false;
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, p, unb64(nonceB64));
    } catch { return false; }
  }

  async function sha256Hex(data) {
    const d = await crypto.subtle.digest("SHA-256", data);
    return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function deriveKey(myPrivatePem, peerPublicPem) {
    const priv = await crypto.subtle.importKey("pkcs8", pemToBytes(myPrivatePem), { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    const pub = await crypto.subtle.importKey("spki", pemToBytes(peerPublicPem), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, priv, 256);
    const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: enc.encode("arx-relay"), info: enc.encode("ar-x-nexus-e2e-v1") },
      hk, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
    );
  }

  /** seal -> nonce(12B) || tag(16B) || ciphertext */
  async function seal(peerPublicKeyPem, myPrivateKeyPem, plaintext) {
    const key = await deriveKey(myPrivateKeyPem, peerPublicKeyPem);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const full = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode("arx"), tagLength: 128 }, key, plaintext));
    const tag = full.slice(full.length - 16), ct = full.slice(0, full.length - 16);
    const out = new Uint8Array(nonce.length + tag.length + ct.length);
    out.set(nonce, 0); out.set(tag, 12); out.set(ct, 28);
    return out;
  }

  /** open sealed box -> plaintext, or null on tampering / wrong recipient */
  async function open(peerPublicKeyPem, myPrivateKeyPem, sealed) {
    try {
      const key = await deriveKey(myPrivateKeyPem, peerPublicKeyPem);
      const nonce = sealed.slice(0, 12), tag = sealed.slice(12, 28), ct = sealed.slice(28);
      const full = new Uint8Array(ct.length + tag.length);
      full.set(ct, 0); full.set(tag, ct.length);
      const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode("arx"), tagLength: 128 }, key, full);
      return new Uint8Array(pt);
    } catch { return null; }
  }

  /* ---- binary frame codec (identical to shared-protocol envelope.ts) ---- */
  function encodeFrame(sessionId, seq, flags, body) {
    const out = new Uint8Array(16 + body.length);
    const view = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) view.setUint8(i, parseInt(sessionId.slice(i * 2, i * 2 + 2) || "00", 16));
    view.setUint32(8, seq, false);
    view.setUint16(12, flags, false);
    view.setUint16(14, 0, false);
    out.set(body, 16);
    return out;
  }
  function decodeFrame(buf) {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    let sessionId = "";
    for (let i = 0; i < 8; i++) sessionId += view.getUint8(i).toString(16).padStart(2, "0");
    return { sessionId, seq: view.getUint32(8, false), flags: view.getUint16(12, false), body: buf.subarray(16) };
  }

  return { b64, unb64, generateIdentity, signNonce, verifyNonceAny, sha256Hex, seal, open, encodeFrame, decodeFrame, p1363ToDer, derToP1363, bytesToPem };
});
