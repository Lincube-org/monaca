-- Workload identity federation: the trust row names a grant, not a scope ceiling — R4-06.
--
-- Reading the minting path showed that an agent token in this product is always grant-scoped:
-- `agent_token` requires `authorization_details` to name a `monaca_grant` before it mints. A bare
-- scope list could therefore never be honoured, so the column was wrong and the row has to point
-- at the grant whose permissions the exchange may hand out. Table is empty (feature unreleased).
ALTER TABLE workload_trust DROP COLUMN IF EXISTS scopes;
ALTER TABLE workload_trust ADD COLUMN IF NOT EXISTS grant_id uuid NOT NULL;
