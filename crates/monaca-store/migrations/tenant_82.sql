-- R2-04: risk-driven step-up authentication.
--
-- `mfa_enabled` stays the master switch; this flag only decides whether a sign-in must pause.
-- Default false: every existing tenant keeps today's behaviour, so the column cannot change
-- anyone's authentication the moment it lands.
ALTER TABLE sign_in_experience ADD COLUMN IF NOT EXISTS mfa_adaptive boolean NOT NULL DEFAULT false;
