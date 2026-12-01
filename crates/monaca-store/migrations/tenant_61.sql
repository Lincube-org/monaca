-- RFC 8628 device authorizations — Batch O.
--
-- The device code is stored only as its SHA-256 hash; the plaintext returns to the device once.
-- `user_code` is the short value the signed-in user types into the verification page. The row's
-- `status` is the polling state machine: pending -> approved | denied -> consumed.

CREATE TABLE IF NOT EXISTS tenant.device_authorizations (
  id              uuid PRIMARY KEY,
  device_code_hash text NOT NULL UNIQUE,
  user_code       text NOT NULL UNIQUE,
  client_id       uuid NOT NULL REFERENCES tenant.clients(id) ON DELETE CASCADE,
  scope           text[] NOT NULL DEFAULT '{}',
  status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  account_id      uuid,
  org_id          uuid,
  session_id      uuid,
  auth_time       timestamptz,
  interval_secs   integer NOT NULL DEFAULT 5 CHECK (interval_secs > 0),
  last_polled_at  timestamptz,
  expires_at      timestamptz NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS device_authorizations_user_code_idx
  ON tenant.device_authorizations (user_code);
CREATE INDEX IF NOT EXISTS device_authorizations_expiry_idx
  ON tenant.device_authorizations (expires_at);
