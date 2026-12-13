-- Control-plane provisioning queue. A tenant remains `provisioning` until its leased job
-- completes; retries reuse the same tenant row and job identity.
CREATE TABLE IF NOT EXISTS provision_jobs (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL REFERENCES tenants(id),
  cluster_id  uuid NOT NULL REFERENCES clusters(id),
  kind        text NOT NULL CHECK (kind IN ('tenant.create')),
  status      text NOT NULL CHECK (status IN ('pending','running','succeeded')),
  attempts    integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  locked_at   timestamptz,
  lock_owner  text,
  last_error  text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS provision_jobs_one_live_tenant_job
  ON provision_jobs (tenant_id, kind) WHERE status IN ('pending','running');
CREATE INDEX IF NOT EXISTS provision_jobs_claim_idx
  ON provision_jobs (status, created_at) WHERE status IN ('pending','running');
