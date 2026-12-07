-- AR-X NEXUS — PostgreSQL schema (v0.1)
-- The dev/test server uses MemoryStorage; this schema is the production target.

CREATE TABLE IF NOT EXISTS accounts (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         CITEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,               -- scrypt: salt:hash
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS devices (
  device_id     TEXT PRIMARY KEY,            -- sha256(publicKeyPem)[0:32]
  account_id    UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  public_key_pem TEXT NOT NULL,
  name          TEXT NOT NULL,
  platform      TEXT NOT NULL,
  paired        BOOLEAN NOT NULL DEFAULT FALSE,
  revoked       BOOLEAN NOT NULL DEFAULT FALSE,
  last_seen     TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS devices_account_idx ON devices(account_id);

CREATE TABLE IF NOT EXISTS pair_codes (
  code        TEXT PRIMARY KEY,              -- 8 chars, Crockford-ish alphabet
  account_id  UUID NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL,
  used        BOOLEAN NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_log (
  id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  action  TEXT NOT NULL,                     -- account.register, device.auth, pair.ok, device.revoke, ai.tool_dispatch, ...
  actor   TEXT NOT NULL,
  target  TEXT NOT NULL,
  meta    JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS audit_at_idx ON audit_log(at DESC);

-- NOTE: no table stores file contents, screen recordings, notification bodies,
-- or sensor streams. Those cross the wire as E2E-sealed bytes and are never
-- persisted server-side (see docs/security/SECURITY.md).
