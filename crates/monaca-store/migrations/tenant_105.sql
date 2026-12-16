-- New MFA recovery codes are sealed with the tenant DEK. Legacy SHA-256 rows remain consumable
-- until their owner replaces the sheet.
ALTER TABLE backup_codes
  ALTER COLUMN code_hash DROP NOT NULL;

ALTER TABLE backup_codes
  ADD COLUMN code_enc bytea;

ALTER TABLE backup_codes
  ADD CONSTRAINT backup_codes_value_present
  CHECK (code_hash IS NOT NULL OR code_enc IS NOT NULL);
