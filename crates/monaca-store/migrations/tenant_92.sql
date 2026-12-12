-- R3: an application can be narrowed to a set of accounts, roles, orgs or groups.
--
-- The table is one allowlist with a `kind` discriminator rather than five tables: every rule answers
-- the same question ("does this rule admit this account") at a different granularity, and a single
-- table keeps the replacement of the whole set a delete-then-insert inside one transaction.
--
-- `role_id` and `group_id` deliberately carry no cross-schema foreign key: roles live in `tenant`
-- while groups live in `org_<oshort>`, and a rule that references a deleted role or group simply
-- never matches. The ids are validated when the rule is written.
CREATE TABLE IF NOT EXISTS client_access_rules (
  id         uuid PRIMARY KEY,
  client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  kind       text NOT NULL CHECK (kind IN ('account','role','org','org_role','group')),
  account_id uuid,
  role_id    uuid,
  org_id     uuid,
  group_id   uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT client_access_rules_shape CHECK (
    (kind = 'account'  AND account_id IS NOT NULL) OR
    (kind = 'role'     AND role_id    IS NOT NULL) OR
    (kind = 'org'      AND org_id     IS NOT NULL) OR
    (kind = 'org_role' AND org_id     IS NOT NULL AND role_id IS NOT NULL) OR
    (kind = 'group'    AND org_id     IS NOT NULL AND group_id IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS client_access_rules_client_kind_idx
  ON client_access_rules (client_id, kind);

CREATE INDEX IF NOT EXISTS client_access_rules_client_idx
  ON client_access_rules (client_id);
