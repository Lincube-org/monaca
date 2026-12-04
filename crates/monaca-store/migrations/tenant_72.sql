-- Bulk account import bookkeeping — R3-05.
--
-- One row per import that actually applied. The row is what makes a client retry safe: the report
-- of what the batch did is stored here, so a second delivery of the same request is answered from
-- the record instead of being applied again.
--
-- Why the digest is stored rather than trusted: the key alone cannot say whether a retry carries
-- the *same* request. A client that reuses a key with a different body still looks like a retry,
-- and answering it with the stored report would tell the caller a batch ran that did not. Storing
-- the digest lets the reader compare the two and answer 409 when they differ, which is the only
-- honest answer available. The digest is also what makes the replay check cheap: comparing a
-- 64-character string is a single index read, whereas re-parsing the body to decide would run the
-- importer's validation a second time — the second implementation of validation this feature is
-- built to avoid.
CREATE TABLE IF NOT EXISTS tenant.import_jobs (
  id              uuid PRIMARY KEY,
  idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 200),
  digest          text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
  report          jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- The key is the whole point: it is what a retry is looked up by, and a second row for the same
  -- key would mean two batches behind one retry.
  UNIQUE (idempotency_key)
);

-- The primary key answers `GET /v1/accounts/imports/{job}`; this index answers the replay lookup
-- by key (via the UNIQUE constraint) and, separately, the retention sweep an operator will
-- eventually want: these rows carry a report each and nothing in R3-05 deletes them.
CREATE INDEX IF NOT EXISTS import_jobs_created_at_idx
    ON tenant.import_jobs (created_at DESC);
