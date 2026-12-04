-- Workload identity federation trust rows — R4-06, ADR-0009.
--
-- One row binds an external platform (its issuer and the audience this deployment expects) to
-- exactly one agent. The binding lives here rather than in the request so a caller holding a valid
-- platform token cannot choose which agent to become.
CREATE TABLE IF NOT EXISTS workload_trust (
  id          uuid PRIMARY KEY,
  issuer      text NOT NULL,
  jwks_uri    text NOT NULL,
  audience    text NOT NULL,
  agent_id    uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  scopes      text[] NOT NULL DEFAULT '{}',
  enabled     boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (issuer, audience)
);
