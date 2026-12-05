-- R6-06: a signed statement about a range of the audit chain, so a third party can verify the
-- chain without being handed the database.
--
-- The signature is over the canonical bytes of (from_seq, org, through_seq, head_hash, issued_at),
-- and the key is deliberately not the tenant's JWT signing key: they rotate on different clocks,
-- and a checkpoint is meant to stay verifiable for years.
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id          uuid PRIMARY KEY,
  org_id      uuid NOT NULL,
  from_seq    bigint NOT NULL,
  through_seq bigint NOT NULL,
  head_hash   text NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  signer_kid  text NOT NULL,
  signature   text NOT NULL,
  CHECK (through_seq >= from_seq)
);
CREATE INDEX IF NOT EXISTS audit_checkpoints_range_idx
  ON audit_checkpoints (org_id, through_seq);
