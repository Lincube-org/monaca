-- Tenant schema, version 59 — session idle timeout & sliding renewal (M2).
--
-- `session_idle_timeout_secs` bounds inactivity per tenant (`1..=session_ttl_secs`).
-- `sessions.idle_expires_at` records the current sliding deadline (never exceeding `expires_at`),
-- and is frozen at expiry so raising `session_idle_timeout_secs` later never resurrects a dead session.

ALTER TABLE tenant.sign_in_experience
  ADD COLUMN IF NOT EXISTS session_idle_timeout_secs integer NOT NULL DEFAULT 2592000
    CHECK (session_idle_timeout_secs >= 1 AND session_idle_timeout_secs <= session_ttl_secs);

ALTER TABLE tenant.sessions
  ADD COLUMN IF NOT EXISTS idle_expires_at timestamptz;

UPDATE tenant.sessions
  SET idle_expires_at = expires_at
  WHERE idle_expires_at IS NULL;

ALTER TABLE tenant.sessions
  ALTER COLUMN idle_expires_at SET NOT NULL,
  ALTER COLUMN idle_expires_at SET DEFAULT now() + interval '30 days';

CREATE INDEX IF NOT EXISTS sessions_idle_expiry_idx
  ON tenant.sessions (idle_expires_at) WHERE revoked_at IS NULL;
