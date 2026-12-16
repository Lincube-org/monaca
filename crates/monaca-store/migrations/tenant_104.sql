-- CIBA unknown-hint decoys — R6-02 account-enumeration protection.
--
-- An authenticated CIBA client receives the same pending response for an unknown login_hint as
-- for a real account. Decoys have no account and can never appear in the account approval list or
-- mint a token. Polling follows the normal pending/slow_down/expired state machine.
CREATE TABLE IF NOT EXISTS tenant.ciba_decoy_requests (
  id              uuid PRIMARY KEY,
  auth_req_id_hash text NOT NULL UNIQUE CHECK (char_length(auth_req_id_hash) = 64),
  client_id       uuid NOT NULL REFERENCES tenant.clients(id) ON DELETE CASCADE,
  interval_secs   integer NOT NULL DEFAULT 5 CHECK (interval_secs > 0),
  last_polled_at  timestamptz,
  expires_at      timestamptz NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ciba_decoy_requests_expiry_idx
  ON tenant.ciba_decoy_requests (expires_at);
