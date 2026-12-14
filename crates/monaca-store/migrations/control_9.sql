-- A capability may authorize at most one broker operation across all gateway instances.
-- The gateway commits this claim before calling the module database. A failed or interrupted
-- operation consumes the capability as well, so retries need a fresh authenticated request.
CREATE TABLE IF NOT EXISTS gateway_module_capabilities (
  module_name text NOT NULL CHECK (module_name ~ '^[a-z][a-z0-9-]{0,39}$'),
  nonce_hash  text NOT NULL CHECK (nonce_hash ~ '^[0-9a-f]{64}$'),
  expires_at  timestamptz NOT NULL,
  PRIMARY KEY (module_name, nonce_hash)
);
CREATE INDEX IF NOT EXISTS gateway_module_capabilities_expiry_idx
  ON gateway_module_capabilities (expires_at);

-- The runtime login can claim a live nonce once and remove only expired claims.
-- FORCE also protects a non-superuser table owner. Provisioning uses the admin login.
ALTER TABLE gateway_module_capabilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE gateway_module_capabilities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS module_capability_claim ON gateway_module_capabilities;
CREATE POLICY module_capability_claim ON gateway_module_capabilities
  FOR INSERT WITH CHECK (expires_at > now() AND expires_at <= now() + interval '30 seconds');
DROP POLICY IF EXISTS module_capability_expire ON gateway_module_capabilities;
CREATE POLICY module_capability_expire ON gateway_module_capabilities
  FOR DELETE USING (expires_at <= now());
