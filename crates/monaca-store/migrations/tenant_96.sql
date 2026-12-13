-- Agent identity revocations are streamed alongside grant and token revocations.
-- The check is widened append-only so existing rows remain valid.
ALTER TABLE tenant.revocation_log
  DROP CONSTRAINT IF EXISTS revocation_log_kind_check;
ALTER TABLE tenant.revocation_log
  ADD CONSTRAINT revocation_log_kind_check
  CHECK (kind IN ('grant', 'token', 'agent'));
