-- OpenID CIBA Core 1.0 backchannel authentication — R6-02.
--
-- A CIBA request is the agent asking a *human* to approve something, out of band. Unlike the device
-- flow (RFC 8628), the human never types a code: the agent names who should approve (`login_hint`),
-- and that account's already-signed-in browser is the approving device.
--
-- `auth_req_id` is stored only as its SHA-256 hash, exactly like a device code: the plaintext returns
-- to the agent once and is never readable from the database afterwards.
--
-- `account_id` is resolved at request time, not at approval time. That is the load-bearing part: the
-- approval handler refuses a session whose account is not this one, so learning an `auth_req_id` is
-- not enough to approve on somebody else's behalf. Approving "whoever asks" would turn the human
-- check into a formality.
--
-- `binding_message` is what the human reads to know *what* they are approving. It is stored verbatim
-- and echoed back on approval, so the page can show the same text the request carried rather than
-- re-deriving it.

CREATE TABLE IF NOT EXISTS tenant.ciba_requests (
  id              uuid PRIMARY KEY,
  auth_req_id_hash text NOT NULL UNIQUE,
  client_id       uuid NOT NULL REFERENCES tenant.clients(id) ON DELETE CASCADE,
  account_id      uuid NOT NULL REFERENCES tenant.accounts(id) ON DELETE CASCADE,
  scope           text[] NOT NULL DEFAULT '{}',
  binding_message text NOT NULL DEFAULT '',
  authorization_details jsonb NOT NULL DEFAULT '[]'::jsonb,
  status          text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
  org_id          uuid,
  session_id      uuid,
  auth_time       timestamptz,
  interval_secs   integer NOT NULL DEFAULT 5 CHECK (interval_secs > 0),
  last_polled_at  timestamptz,
  expires_at      timestamptz NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now()
);

-- The account centre lists what is waiting for this account's decision, newest first.
CREATE INDEX IF NOT EXISTS ciba_requests_account_idx
  ON tenant.ciba_requests (account_id, created_at DESC) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS ciba_requests_expiry_idx
  ON tenant.ciba_requests (expires_at);
