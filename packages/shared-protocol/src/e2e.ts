/**
 * AR-X NEXUS — end-to-end crypto for relay/file payloads.
 * ECDH P-256 (platform support: WebCrypto, node:crypto, Android Keystore/Tink)
 * -> HKDF-SHA256 -> AES-256-GCM. The relay server routes sealed boxes; it cannot read them.
 */
import {
  createCipheriv, createDecipheriv, createHash, diffieHellman, hkdfSync, randomBytes,
  generateKeyPairSync, createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify,
  KeyObject,
} from "node:crypto";

export interface P256KeyPair { publicKeyPem: string; privateKeyPem: string }

export function generateP256KeyPair(): P256KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

export function signNonce(privateKeyPem: string, nonce: string): string {
  const key: KeyObject = createPrivateKey(privateKeyPem);
  // Wire rule (all platforms): sign the RAW nonce bytes (base64-decoded).
  return nodeSign("sha256", nonceToBytes(nonce), { key, dsaEncoding: "der" }).toString("base64");
}

export function verifyNonce(publicKeyPem: string, nonce: string, signatureB64: string): boolean {
  try {
    const key: KeyObject = createPublicKey(publicKeyPem);
    return nodeVerify("sha256", nonceToBytes(nonce), { key, dsaEncoding: "der" }, Buffer.from(signatureB64, "base64"));
  } catch {
    return false;
  }
}

/** The bytes a challenge signature covers: the raw base64-decoded nonce. */
export function nonceToBytes(nonce: string): Buffer {
  const b = Buffer.from(nonce, "base64");
  return b.length > 0 ? b : Buffer.from(nonce, "utf8");
}

export function sharedSecret(privateKeyPem: string, peerPublicKeyPem: string): Buffer {
  return diffieHellman({
    privateKey: createPrivateKey(privateKeyPem),
    publicKey: createPublicKey(peerPublicKeyPem),
  });
}

export function deriveSessionKey(shared: Buffer, salt: string): Buffer {
  return Buffer.from(hkdfSync("sha256", shared, Buffer.from(salt, "utf8"), Buffer.from("ar-x-nexus-e2e-v1"), 32));
}

/** Seal plaintext to a peer's public key. Returns nonce(12B) || tag(16B) || ciphertext. */
export function seal(peerPublicKeyPem: string, myPrivateKeyPem: string, plaintext: Uint8Array, aad = "arx"): Uint8Array {
  const key = deriveSessionKey(sharedSecret(myPrivateKeyPem, peerPublicKeyPem), "arx-relay");
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Uint8Array.from(Buffer.concat([nonce, tag, ct]));
}

/** Open a sealed box. Returns null on tampering / wrong recipient (AEAD auth failure). */
export function open(peerPublicKeyPem: string, myPrivateKeyPem: string, sealed: Uint8Array, aad = "arx"): Uint8Array | null {
  try {
    const key = deriveSessionKey(sharedSecret(myPrivateKeyPem, peerPublicKeyPem), "arx-relay");
    const buf = Buffer.from(sealed);
    if (buf.length < 28) return null;
    const nonce = buf.subarray(0, 12), tag = buf.subarray(12, 28), ct = buf.subarray(28);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(tag);
    return Uint8Array.from(Buffer.concat([decipher.update(ct), decipher.final()]));
  } catch {
    return null;
  }
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}
