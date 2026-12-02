-- Breached-password check — R2-05.
--
-- A tenant may refuse a password that appears in a public breach corpus. The check itself is a
-- local table (§ R2-05 allows "本地库"), so this column only records whether the tenant wants it;
-- turning it off is for a tenant whose own policy already covers this, not a default.
--
-- `true` on purpose. The default of a security control is the value a tenant gets *without*
-- deciding, and a check that is off until someone finds a switch protects nobody. An existing
-- account whose password is on the list keeps working — the check runs when a password is *set*,
-- not when it is verified — so this changes the next password change, not the current sign-in.

ALTER TABLE sign_in_experience
  ADD COLUMN IF NOT EXISTS password_reject_breached boolean NOT NULL DEFAULT true;
