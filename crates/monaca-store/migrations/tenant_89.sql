-- P0: enterprise OIDC starts a real OIDC authorization request.
--
-- The state used to carry only the interaction: no `nonce` for the ID token, no PKCE verifier for
-- the code exchange, and the callback therefore had nothing to compare a provider's claims against.
-- The verifier is a credential and is sealed with the tenant DEK; the nonce is public.
ALTER TABLE sso_states
  ADD COLUMN IF NOT EXISTS code_verifier_enc bytea,
  ADD COLUMN IF NOT EXISTS nonce text;
