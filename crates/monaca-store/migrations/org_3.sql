-- User groups — R3-03, per ADR-0006.
--
-- A group is organisation-scoped because membership is: `members` lives here, leaving the org must
-- take group membership with it, and the same person may be in different groups in different orgs.
--
-- `group_roles` references this schema's `roles` (the ones `member_roles` already binds, carrying
-- resource scopes) and NOT `tenant.roles`, which governs management-API permissions. ADR-0006
-- records why: two role tables, two axes, and picking the wrong one produces a foreign key that
-- looks correct while granting nothing.
--
-- Bindings are references, never copies: removing someone from a group is one DELETE rather than a
-- sweep that can half-succeed, and editing a role's scopes immediately reaches every member.

CREATE TABLE IF NOT EXISTS groups (
  id           uuid PRIMARY KEY,
  name         text NOT NULL UNIQUE,
  display_name text NOT NULL DEFAULT '',
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS group_members (
  group_id   uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  account_id uuid NOT NULL REFERENCES members(account_id) ON DELETE CASCADE,
  added_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (group_id, account_id)
);

CREATE TABLE IF NOT EXISTS group_roles (
  group_id uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  role_id  uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, role_id)
);

CREATE INDEX IF NOT EXISTS group_members_account_idx ON group_members (account_id);
