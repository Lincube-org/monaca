-- Encrypted tenant-create parameters consumed by the cluster provisioner.
-- The request carries the initial admin password and client secret. It is sealed by the platform
-- KEK before it enters the control plane and is opened only by the provisioner for that cluster.
ALTER TABLE provision_jobs
  ADD COLUMN IF NOT EXISTS request_enc bytea;
