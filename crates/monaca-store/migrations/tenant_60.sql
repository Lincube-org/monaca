-- Dynamic client registration policy and the client quota — Batch O.
--
-- `dcr_policy` is a singleton like `sign_in_experience`: the management page can flip the
-- Initial Access Token requirement without a second read path. `usage_counters.max_clients`
-- is the tenant's client cap; NULL means unlimited.

CREATE TABLE IF NOT EXISTS tenant.dcr_policy (
  singleton                     boolean NOT NULL PRIMARY KEY DEFAULT true CHECK (singleton),
  require_initial_access_token  boolean NOT NULL DEFAULT false,
  updated_at                    timestamptz NOT NULL DEFAULT now()
);

INSERT INTO tenant.dcr_policy (singleton) VALUES (true) ON CONFLICT DO NOTHING;

ALTER TABLE tenant.usage_counters
  ADD COLUMN IF NOT EXISTS max_clients bigint CHECK (max_clients IS NULL OR max_clients >= 0);
