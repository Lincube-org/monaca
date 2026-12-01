-- Phone number as a sign-in identifier — ADR-0005, R2-02.
--
-- `tenant_49` removed the `phone` kind because no phone flow existed then. ADR-0005 accepts the
-- reversal for the domestic market, so the kind returns. A phone identifier is written only after
-- an SMS code was redeemed for that exact number, and `value` holds E.164, so the existing
-- UNIQUE (kind, value) is the uniqueness domain without a second index.
--
-- `accounts.primary_email` stays NOT NULL and is the account's addressing key. A phone-first
-- account carries `{e164}@phone.invalid`, an RFC 2606 reserved domain that can never be registered
-- or delivered to, on the same principle as the China social placeholders.

ALTER TABLE tenant.account_identifiers
  DROP CONSTRAINT IF EXISTS account_identifiers_kind_check;

ALTER TABLE tenant.account_identifiers
  ADD CONSTRAINT account_identifiers_kind_check
  CHECK (kind IN ('email','username','phone'));

-- A phone identifier is only ever written verified, so the column is not nullable for that kind.
ALTER TABLE tenant.account_identifiers
  DROP CONSTRAINT IF EXISTS account_identifiers_phone_verified_check;

ALTER TABLE tenant.account_identifiers
  ADD CONSTRAINT account_identifiers_phone_verified_check
  CHECK (kind <> 'phone' OR verified_at IS NOT NULL);

-- One phone per account, like one username per account. The unique index makes the "which number
-- reaches this account" question have exactly one answer.
CREATE UNIQUE INDEX IF NOT EXISTS account_identifiers_one_phone_idx
  ON tenant.account_identifiers (account_id) WHERE kind = 'phone';

-- Sign-in experience: phone login and phone sign-up are separate switches (ADR-0005 §4).
ALTER TABLE tenant.sign_in_experience
  ADD COLUMN IF NOT EXISTS phone_sign_in_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE tenant.sign_in_experience
  DROP CONSTRAINT IF EXISTS sign_in_experience_sign_up_identifiers_check;

ALTER TABLE tenant.sign_in_experience
  ADD CONSTRAINT sign_in_experience_sign_up_identifiers_check
  CHECK (sign_up_identifiers <@ ARRAY['email','username','phone']::text[]
         AND array_length(sign_up_identifiers, 1) >= 1);

-- The phone sign-in code gets its own purpose, so a code minted to prove a number for a tenant
-- (`sms_verification`) cannot be redeemed to sign in to an account, and vice versa.
ALTER TABLE tenant.verification_codes
  DROP CONSTRAINT IF EXISTS verification_codes_purpose_check;

ALTER TABLE tenant.verification_codes
  ADD CONSTRAINT verification_codes_purpose_check
  CHECK (purpose IN ('sign_up','sign_in','password_reset','email_change','delete_account',
                     'sign_in_link','sms_verification','phone_sign_in'));

-- The built-in copy for a purpose lives in `message_templates`, whose purpose list is a column
-- check. A new purpose must be admitted here too, or provisioning cannot seed its row and every
-- tenant creation fails on the constraint.
ALTER TABLE tenant.message_templates
  DROP CONSTRAINT IF EXISTS message_templates_purpose_check;

ALTER TABLE tenant.message_templates
  ADD CONSTRAINT message_templates_purpose_check
  CHECK (purpose IN
    ('sign_up','sign_in','password_reset','email_change','delete_account',
     'sign_in_link','email_changed','password_changed','account_deleted',
     'invitation','sms_verification','phone_sign_in'));

-- Tenant overrides mirror the built-in list; a purpose admitted above but not here would make the
-- built-in copy unoverridable.
ALTER TABLE tenant.message_template_overrides
  DROP CONSTRAINT IF EXISTS message_template_overrides_purpose_check;

ALTER TABLE tenant.message_template_overrides
  ADD CONSTRAINT message_template_overrides_purpose_check
  CHECK (purpose IN
    ('sign_up','sign_in','password_reset','email_change','delete_account',
     'sign_in_link','email_changed','password_changed','account_deleted',
     'invitation','sms_verification','phone_sign_in'));
