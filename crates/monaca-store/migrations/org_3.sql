-- User groups — R3-03. SCIM Groups (R3-01) is expressed in terms of these tables.
--
-- A group is an org-scoped named collection of accounts. It is deliberately NOT `members.role`:
-- that column is the membership rank (owner/admin/member) and exactly one value at a time, while an
-- account may be in any number of groups. Roles are bound to a group rather than duplicated into
-- `member_roles`, so removing someone from a group withdraws the role in one delete instead of a
-- sweep that can be half-applied.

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

-- Binding a role to a group grants that role's scopes to every member. The FK to `roles` makes
-- deleting a role take its bindings with it, so no group can point at a role that no longer exists.
CREATE TABLE IF NOT EXISTS group_roles (
  group_id uuid NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  role_id  uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  PRIMARY KEY (group_id, role_id)
);

CREATE INDEX IF NOT EXISTS group_members_account_idx ON group_members (account_id);
