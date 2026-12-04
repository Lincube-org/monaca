-- SCIM API keys bound to one organisation — R3-01, ADR-0007 option 1.
--
-- A SCIM Group is organisation-scoped (ADR-0006), but the SCIM path carries only the tenant, so a
-- key has to say which organisation it acts in. Making this a property of the credential rather than
-- a request parameter means the configuration an administrator writes and the isolation the service
-- enforces are the same fact: a key without an organisation simply cannot create groups, instead of
-- falling back to "the first organisation".
ALTER TABLE tenant.api_keys ADD COLUMN IF NOT EXISTS org_id uuid;

-- No foreign key: the org lives in a different schema (org_<oshort>), and a cross-schema FK would
-- couple the tenant template to every organisation's lifetime. The Groups handler resolves the org
-- and answers 400 when it no longer exists, which is the observable behaviour that matters.
