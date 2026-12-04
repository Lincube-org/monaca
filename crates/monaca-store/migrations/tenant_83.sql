-- R4-03: the SP's own key for signing outgoing AuthnRequests (ADR 0012).
--
-- Separate from tenant.signing_keys on purpose: that table is ES256 and rotates on a schedule,
-- while an SP signing key is RSA and can only be retired once the administrator has registered
-- the replacement at the IdP — a human process of unknown duration. Sharing a table would mean
-- sharing a rotation policy, and one of the two users would get it wrong.
CREATE TABLE IF NOT EXISTS saml_sp_keys (
  id          uuid PRIMARY KEY,
  private_enc bytea NOT NULL,
  cert_pem    text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  retired_at  timestamptz
);
-- At most one live key: an AuthnRequest can only be signed by one, and a second live row would
-- make which one a matter of query order.
CREATE UNIQUE INDEX IF NOT EXISTS saml_sp_keys_active_idx
  ON saml_sp_keys ((retired_at IS NULL)) WHERE retired_at IS NULL;
