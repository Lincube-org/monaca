-- Signed audit chain checkpoints — R6-06, ADR 0014.
--
-- A checkpoint is a statement about a range of this org's chain: "as of `through_seq`, the head
-- hash was X". It lives beside the chain it describes, in the same schema, so a verifier that has
-- the chain has the checkpoints too.
--
-- `head_hash` is `bytea` on purpose: it is compared to `audit_events.hash`, which is `bytea`. A
-- text column would have meant a hex encode/decode at every comparison, and the first place that
-- got it wrong would be a verifier that rejects a valid chain.
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id          uuid PRIMARY KEY,
  from_seq    bigint NOT NULL,
  through_seq bigint NOT NULL,
  head_hash   bytea NOT NULL,
  issued_at   timestamptz NOT NULL DEFAULT now(),
  signer_kid  text NOT NULL,
  signature   text NOT NULL,
  CHECK (through_seq >= from_seq)
);
CREATE INDEX IF NOT EXISTS audit_checkpoints_range_idx ON audit_checkpoints (through_seq);
