-- Tenant schema, version 58 — ES256 signing key rotation/overlap & private_key_jwt jti replay protection (M2).
--
-- Separating "active for signing" (`is_active`) from "published in JWKS during overlap"
-- (`retired_at IS NULL AND overlap_until > now()`) allows one active key alongside retiring keys
-- without breaking `signing_keys_active_idx`. `client_assertion_replays` enforces §7.4 single-use `jti`.

DROP INDEX IF EXISTS tenant.signing_keys_active_idx;

ALTER TABLE tenant.signing_keys
  ADD COLUMN IF NOT EXISTS is_active boolean,
  ADD COLUMN IF NOT EXISTS rotated_at timestamptz,
  ADD COLUMN IF NOT EXISTS overlap_until timestamptz;

UPDATE tenant.signing_keys
  SET is_active = (retired_at IS NULL)
  WHERE is_active IS NULL;

ALTER TABLE tenant.signing_keys
  ALTER COLUMN is_active SET NOT NULL,
  ALTER COLUMN is_active SET DEFAULT false;

CREATE UNIQUE INDEX IF NOT EXISTS signing_keys_active_idx
  ON tenant.signing_keys (alg) WHERE is_active;

CREATE TABLE IF NOT EXISTS tenant.client_assertion_replays (
  client_id  text NOT NULL,
  jti        text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (client_id, jti)
);

CREATE INDEX IF NOT EXISTS client_assertion_replays_expiry_idx
  ON tenant.client_assertion_replays (expires_at);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'monaca_app') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON tenant.client_assertion_replays TO monaca_app;
  END IF;
END $$;
