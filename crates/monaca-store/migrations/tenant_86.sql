-- R5-02: instance-level policies, ADR 0015.
--
-- One policy per (resource type, action). The policy text is Cedar; the identity server never
-- evaluates it for a resource it has not been given attributes for, so a row here is a decision
-- waiting for an instance, not a grant.
CREATE TABLE IF NOT EXISTS instance_policies (
  id            uuid PRIMARY KEY,
  resource_type text NOT NULL,
  action        text NOT NULL,
  policy_text   text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (resource_type, action)
);
