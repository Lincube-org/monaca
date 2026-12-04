-- R1-08: mTLS client authentication.
--
-- The original constraint enumerated the three secret- and key-based methods, so switching a client
-- to `tls_client_auth` failed the CHECK — a 500 at the API, not a 400, because nothing validated
-- the value before the database did. Widening it here keeps the database the single authority on
-- what a method may be.
ALTER TABLE clients DROP CONSTRAINT IF EXISTS clients_token_auth_method_check;
ALTER TABLE clients ADD CONSTRAINT clients_token_auth_method_check
  CHECK (token_auth_method IN ('none','client_secret_basic','client_secret_post','private_key_jwt','tls_client_auth'));

-- A certificate is a credential of its own, so a confidential client using mTLS does not need a
-- secret either. Without this, pinning a certificate for a secret-less client would fail the same
-- way.
ALTER TABLE clients DROP CONSTRAINT IF EXISTS clients_check;
ALTER TABLE clients ADD CONSTRAINT clients_check
  CHECK (kind = 'public' OR secret_hash IS NOT NULL OR token_auth_method IN ('private_key_jwt','tls_client_auth'));
