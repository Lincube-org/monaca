-- R4-04: encrypted assertions are accepted only where an administrator asks for them.
--
-- The SP already holds the key pair the IdP would encrypt to (ADR 0012), and the pre-scan accepts
-- exactly one encrypted assertion with no plaintext sibling. What was missing was a way to say "yes,
-- for this provider" without saying it for every provider: decryption happens inside the SAML
-- library, so the re-scan defence the ADR wanted is not available, and a per-connector opt-in keeps
-- that trade-off where the operator can see it.
ALTER TABLE saml_connectors
  ADD COLUMN IF NOT EXISTS accept_encrypted_assertions boolean NOT NULL DEFAULT false;
