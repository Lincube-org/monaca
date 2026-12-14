-- Persist the grants each OAuth client is registered to use. Existing metadata clients are
-- restricted to authorization-code flows. The seeded automation client keeps its machine grant.
ALTER TABLE tenant.clients
  ADD COLUMN IF NOT EXISTS grant_types text[] NOT NULL
  DEFAULT ARRAY['authorization_code', 'refresh_token'];

UPDATE tenant.clients
SET grant_types = CASE
  WHEN metadata_url IS NOT NULL
    THEN ARRAY['authorization_code', 'refresh_token']::text[]
  WHEN client_id = 'monaca-admin'
    THEN ARRAY['client_credentials']::text[]
  WHEN kind = 'public'
    THEN ARRAY['authorization_code', 'refresh_token']::text[]
  ELSE ARRAY['authorization_code', 'refresh_token', 'client_credentials']::text[]
END;

ALTER TABLE tenant.clients
  ADD CONSTRAINT clients_grant_types_nonempty CHECK (cardinality(grant_types) > 0);
