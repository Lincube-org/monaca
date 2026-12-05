-- R6-06: the key that signs audit chain checkpoints.
--
-- Deliberately not `tenant.signing_keys`: that key signs access tokens and rotates on a schedule,
-- while a checkpoint is meant to stay verifiable for years. Sharing a row would tie two different
-- lifetimes together (the same argument as ADR 0012's SP key).
CREATE TABLE IF NOT EXISTS audit_checkpoint_keys (
  id          uuid PRIMARY KEY,
  private_enc bytea NOT NULL,
  public_jwk  jsonb NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  retired_at  timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS audit_checkpoint_keys_active_idx
  ON audit_checkpoint_keys ((retired_at IS NULL)) WHERE retired_at IS NULL;
