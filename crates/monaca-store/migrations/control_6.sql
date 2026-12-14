-- Shared authentication per-IP fixed-window counters.
-- The bucket hash is an HMAC digest of the normalized address; raw IPs are never persisted.
CREATE TABLE IF NOT EXISTS auth_ip_rate_buckets (
  bucket_hash  bytea NOT NULL,
  endpoint     text NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 128),
  window_start timestamptz NOT NULL,
  count        integer NOT NULL CHECK (count >= 0),
  expires_at   timestamptz NOT NULL CHECK (expires_at > window_start),
  PRIMARY KEY (bucket_hash, endpoint, window_start),
  CONSTRAINT auth_ip_rate_buckets_hash_len CHECK (octet_length(bucket_hash) = 32)
);
-- The primary key retains window history semantics while this unique key makes one active
-- counter per (address bucket, endpoint) upsertable and bounds normal operation to one row.
CREATE UNIQUE INDEX IF NOT EXISTS auth_ip_rate_buckets_current_key
  ON auth_ip_rate_buckets (bucket_hash, endpoint);
CREATE INDEX IF NOT EXISTS auth_ip_rate_buckets_expiry_idx
  ON auth_ip_rate_buckets (expires_at);
