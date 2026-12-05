-- R1-10: a client whose identity is a URL rather than a row an operator typed in.
--
-- The document is the source; this row is a materialized cache of it, updated when the TTL expires.
-- The column records where it came from so an administrator can see why the row exists and what
-- will overwrite it.
ALTER TABLE clients ADD COLUMN IF NOT EXISTS metadata_url text;
