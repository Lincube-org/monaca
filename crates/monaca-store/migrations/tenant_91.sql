-- R2: password history, expiry and a forced change.
--
-- The two switches live on `sign_in_experience` because they are tenant policy, exactly like the
-- password length and rejection rules next to them. `0` keeps today's behaviour — no expiry, and
-- a history depth of five rows is enough to refuse the last five passwords without keeping a
-- credential-shaped archive.
ALTER TABLE sign_in_experience
  ADD COLUMN IF NOT EXISTS password_expiry_days integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS password_history_depth integer NOT NULL DEFAULT 5;

-- `password_changed_at` is backfilled: a deploy must never expire every existing password at once.
ALTER TABLE accounts
  ADD COLUMN IF NOT EXISTS password_changed_at timestamptz,
  ADD COLUMN IF NOT EXISTS password_must_change boolean NOT NULL DEFAULT false;

UPDATE accounts SET password_changed_at = now() WHERE password_changed_at IS NULL;

-- Superseded password hashes. `secret_enc` holds the PHC string exactly as `credentials` stores
-- it; a hash is not a credential that can be replayed, so it is not sealed.
CREATE TABLE IF NOT EXISTS password_history (
  id         uuid PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  secret_enc bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS password_history_account_idx
  ON password_history (account_id, created_at DESC);

-- The interaction parks on a password change instead of carrying a pending account in memory, so
-- a reload resumes the same step like the TOTP challenge does.
ALTER TABLE interactions
  ADD COLUMN IF NOT EXISTS password_change_account uuid;
