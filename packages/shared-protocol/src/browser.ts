/** Browser-safe subset of the AR-X protocol: envelope + message catalog + frame codec.
 *  (e2e.ts is Node-only — browser clients use the WebCrypto implementation in
 *  apps/windows-client/src/lib/webcrypto.ts with identical algorithms.) */
export * from "./envelope.js";
export * from "./messages.js";
