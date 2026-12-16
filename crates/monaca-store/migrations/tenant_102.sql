-- Record the last accepted RFC 6238 counter so a displayed TOTP code is single-use.
ALTER TABLE tenant.credentials
  ADD COLUMN IF NOT EXISTS last_totp_step bigint;

DELETE FROM tenant.credentials older
USING tenant.credentials newer
WHERE older.kind = 'totp'
  AND newer.kind = 'totp'
  AND older.account_id = newer.account_id
  AND (older.created_at < newer.created_at
       OR (older.created_at = newer.created_at AND older.id < newer.id));

CREATE UNIQUE INDEX IF NOT EXISTS credentials_one_totp_per_account_idx
  ON tenant.credentials (account_id) WHERE kind = 'totp';
