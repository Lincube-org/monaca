-- R1-08: an mTLS client authenticates with its certificate, so it holds no secret.
--
-- The previous CHECK forced one (`kind = 'confidential'` required a secret unless the method was
-- `private_key_jwt`), which made a confidential mTLS client impossible and left `tls_client_auth`
-- unreachable from the API.
ALTER TABLE clients DROP CONSTRAINT IF EXISTS clients_check;
ALTER TABLE clients ADD CONSTRAINT clients_check
  CHECK (kind = 'public' OR secret_hash IS NOT NULL
         OR token_auth_method IN ('private_key_jwt', 'tls_client_auth'));
