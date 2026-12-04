-- R3-07: explicit invitation acceptance.
--
-- An invitation may carry a one-time acceptance token. It is an *additional* factor, not a
-- replacement for the email rule: the token identifies which invitation, and acceptance still
-- requires the signed-in account's primary email to equal the invited address. A forwarded token
-- therefore gets nobody into the organization, which is the property the original design bought by
-- having no token at all.
ALTER TABLE organization_invitations ADD COLUMN IF NOT EXISTS acceptance_token_hash text;
CREATE UNIQUE INDEX IF NOT EXISTS organization_invitations_token_idx
  ON organization_invitations (acceptance_token_hash)
  WHERE acceptance_token_hash IS NOT NULL;
