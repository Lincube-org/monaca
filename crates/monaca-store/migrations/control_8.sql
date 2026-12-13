-- Shared gateway BFF state. Identifiers and hashes are deliberately opaque; encrypted
-- payloads are produced by the gateway with MONACA_GATEWAY_SESSION_KEY.
CREATE TABLE IF NOT EXISTS gateway_login_tickets (
  state_hash     text PRIMARY KEY,
  payload        text NOT NULL,
  created_at     timestamptz NOT NULL,
  expires_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS gateway_login_tickets_expiry_idx
  ON gateway_login_tickets (expires_at);

CREATE TABLE IF NOT EXISTS gateway_sessions (
  session_id_hash  text PRIMARY KEY,
  access_token_hash text NOT NULL,
  payload          text NOT NULL,
  created_at       timestamptz NOT NULL,
  touched_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS gateway_sessions_expiry_idx
  ON gateway_sessions (expires_at);
