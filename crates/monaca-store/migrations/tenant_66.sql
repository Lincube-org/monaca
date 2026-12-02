-- Webhook dead letters, replay and idempotency — R8-04.
--
-- Before this migration a failed delivery was recorded and then forgotten: the payload was never
-- stored, so there was nothing to replay, and a receiver had no key to deduplicate a retry. Both
-- gaps are fixed here.
--
-- 1. `payload` keeps the exact bytes the endpoint was sent, so a replay re-sends what the receiver
--    would have got rather than re-rendering from an audit row that may since have changed.
-- 2. `idempotency_key` is derived from the audit event id and the webhook id, so it is stable
--    across the first attempt, the internal retries and every manual replay. A receiver that
--    deduplicates on it sees one event however many times it is delivered.
-- 3. `dead_lettered_at` marks a delivery whose attempts are exhausted. It is a timestamp rather
--    than a boolean so the console can say when it gave up, and `replayed_at`/`replay_of` record
--    what came of it.

ALTER TABLE webhook_deliveries
  ADD COLUMN IF NOT EXISTS payload jsonb,
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS dead_lettered_at timestamptz,
  ADD COLUMN IF NOT EXISTS replayed_at timestamptz,
  ADD COLUMN IF NOT EXISTS replay_of uuid REFERENCES webhook_deliveries(id) ON DELETE SET NULL;

-- Rows written before this migration have no stored payload, so they cannot be replayed. Their key
-- is derived from their own id: unique, stable, and obviously synthetic.
UPDATE webhook_deliveries
   SET idempotency_key = 'legacy:' || id::text
 WHERE idempotency_key IS NULL;

ALTER TABLE webhook_deliveries
  ALTER COLUMN idempotency_key SET NOT NULL;

-- A receiver deduplicates on the key, so the server must not mint two rows for one key either: a
-- duplicate delivery of the same event to the same hook is a bug, and the unique index turns it
-- into one instead of a silently doubled side effect.
CREATE UNIQUE INDEX IF NOT EXISTS webhook_deliveries_idempotency_idx
  ON webhook_deliveries (webhook_id, idempotency_key);

-- The dead-letter listing is "failed and not yet replayed, newest first", which this partial index
-- answers without scanning the successful deliveries that dominate the table.
CREATE INDEX IF NOT EXISTS webhook_deliveries_dead_letter_idx
  ON webhook_deliveries (webhook_id, created_at DESC)
  WHERE dead_lettered_at IS NOT NULL AND replayed_at IS NULL;

-- Backfill: a delivery that already exhausted its attempts and failed is a dead letter. The bound
-- is the same 3 the server uses; a row with fewer attempts was abandoned for another reason and is
-- left alone rather than guessed at.
UPDATE webhook_deliveries
   SET dead_lettered_at = created_at
 WHERE success = false
   AND dead_lettered_at IS NULL
   AND attempts >= 3;
