-- Single-use workload federation assertions. The issuer is part of the key so two trusted
-- platforms may choose the same jti without colliding.
CREATE TABLE IF NOT EXISTS tenant.workload_assertion_replays (
  issuer      text NOT NULL,
  jti         text NOT NULL,
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, jti)
);
CREATE INDEX IF NOT EXISTS workload_assertion_replays_expiry_idx
  ON tenant.workload_assertion_replays (expires_at);
