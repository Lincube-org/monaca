-- The revocation log a verifier subscribes to — R6-04.
--
-- Access tokens are self-contained JWTs, so a resource server cannot see `grants.revoked_at` or
-- `revoked_access_tokens`. Until now the only way it learned about a revocation was waiting for the
-- 5-minute delegated-token TTL to drain, which with multi-hop chains means a revoked grant keeps
-- working for a full TTL *per remaining link*.
--
-- This table is an append-only, monotonically numbered log rather than a set of "currently revoked"
-- rows, because a verifier that disconnects must be able to ask "what did I miss". A set can only
-- answer "what is revoked now", and an expired revocation that was pruned from a set is
-- indistinguishable from one that never happened — so a reconnecting verifier would silently keep
-- honouring a grant it never heard was revoked.
--
-- `seq` is the cursor. `bigserial` rather than a counter column so concurrent appends cannot collide
-- and no reader has to lock to find the high-water mark.
--
-- `expires_at` is when the revocation stops mattering: once every token the grant could have minted
-- has expired on its own, the entry is dead weight. `prune_revocations` deletes only rows past that
-- point, and only rows a subscriber has plausibly already seen — see the store method.
CREATE TABLE IF NOT EXISTS tenant.revocation_log (
  seq        bigserial PRIMARY KEY,
  kind       text NOT NULL CHECK (kind IN ('grant', 'token')),
  target     uuid NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT now()
);

-- The stream reads `WHERE seq > $1 ORDER BY seq`, so the primary key already serves it; this index
-- only helps `prune_revocations`, which walks by expiry.
CREATE INDEX IF NOT EXISTS revocation_log_expiry_idx ON tenant.revocation_log (expires_at);
