-- P1: SCIM `externalId` is declared and echoed, so it has to be stored.
--
-- A separate table rather than an accounts column keeps the account row and every query that
-- selects it unchanged; the id is scoped to this tenant database and unique because an identity
-- provider uses it to address exactly one user.
CREATE TABLE IF NOT EXISTS scim_user_external_ids (
  account_id  uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  external_id text NOT NULL UNIQUE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
