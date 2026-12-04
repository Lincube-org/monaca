-- Step-up authentication: acr / amr on the authorization code — R1-05.
--
-- The token endpoint reads the code, not the interaction, so the strength of the authentication
-- has to travel with the code itself. These two columns are that journey's last leg: `acr` is the
-- level actually achieved ("1" single factor, "2" second factor satisfied) and `amr` the methods
-- that got there (`{"pwd"}` or `{"pwd","mfa"}`).
--
-- Nullable on purpose. A code minted by the silent-SSO shortcut reuses a session whose strength
-- this provider does not record, and a guess would be a false statement inside a signed token;
-- absent claims say "unknown" instead of "password only".
ALTER TABLE tenant.auth_codes ADD COLUMN IF NOT EXISTS acr text;
ALTER TABLE tenant.auth_codes ADD COLUMN IF NOT EXISTS amr text[];
