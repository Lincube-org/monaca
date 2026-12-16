-- Bounded retention for authentication, delivery and replay state (P2-5).
--
-- Existing expiry indexes cover live lookups, but several are partial and omit consumed rows.
-- These full/retention indexes let the background janitor delete old state in small batches.
CREATE INDEX IF NOT EXISTS rate_limit_counters_retention_idx
  ON tenant.rate_limit_counters (window_start);
CREATE INDEX IF NOT EXISTS verification_codes_retention_idx
  ON tenant.verification_codes (expires_at);
CREATE INDEX IF NOT EXISTS auth_codes_retention_idx
  ON tenant.auth_codes (expires_at);
CREATE INDEX IF NOT EXISTS par_requests_retention_idx
  ON tenant.par_requests (expires_at);
CREATE INDEX IF NOT EXISTS social_states_retention_idx
  ON tenant.social_states (expires_at);
CREATE INDEX IF NOT EXISTS sso_states_retention_idx
  ON tenant.sso_states (expires_at);
CREATE INDEX IF NOT EXISTS social_link_requests_retention_idx
  ON tenant.social_link_requests (expires_at);
CREATE INDEX IF NOT EXISTS mcp_oauth_states_retention_idx
  ON tenant.mcp_oauth_states (expires_at);
CREATE INDEX IF NOT EXISTS outbox_retention_idx
  ON tenant.outbox (created_at);
CREATE INDEX IF NOT EXISTS webhook_deliveries_retention_idx
  ON tenant.webhook_deliveries (created_at);
CREATE INDEX IF NOT EXISTS webhook_deliveries_replay_of_idx
  ON tenant.webhook_deliveries (replay_of) WHERE replay_of IS NOT NULL;
