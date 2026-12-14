-- Allocate audit sequence numbers from the locked audit_chain_head row.
-- PostgreSQL identity sequences advance outside the surrounding transaction, so a rolled-back
-- append used to leave a permanent gap that made verification fail forever.
ALTER TABLE audit_events
  ALTER COLUMN seq DROP IDENTITY IF EXISTS;
