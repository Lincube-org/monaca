# ADR-0005: Phone Number as a Sign-In Identifier (R2-02)

- **Status:** Accepted
- **Date:** 2026-12-02
- **Supersedes:** ADR-0003 §1 (the "no phone number as an account login identifier" exclusion)
- **Deciders:** Monaca Architecture (`docs/requirements.md §3 R2-02`, `docs/roadmap.md` Batch P)

## Context

ADR-0003 §1 recorded a deliberate exclusion: `tenant_49` removed the `phone` kind from
`account_identifiers`, because at that time SMS was only a verification channel and no endpoint
accepted a phone number. That decision was correct for the then-current target market.

The target market has since been fixed as **domestic Chinese enterprises first, overseas second**
(`docs/requirements.md §5`). In that market a mobile number is the primary consumer identifier,
and a product that cannot sign a user up or in by phone is not viable. `R2-02` is therefore a
P1 admission-level requirement, and ADR-0003 §7 requires an accepted ADR before the exclusion is
overturned.

This ADR decides the identity model. The question is not "can we store a phone number" — that is
already possible as a verification channel — but **what a phone number means**: is it a primary
identifier that can create and address an account, or a verified attribute hanging off an email
account?

## Decision

### 1. A phone number is a first-class identifier, not an attribute

`account_identifiers` regains `kind = 'phone'` and becomes the single place a sign-in identifier
lives, exactly like `email` and `username`. There is no separate `accounts.phone` column: a
duplicate column would create two sources of truth for "which number reaches this account" and
two uniqueness domains.

The `accounts.primary_email` column stays `NOT NULL` and stays the account's addressing key for
mail. A phone-first account gets a **reserved placeholder** address on the same principle as the
China social providers (`docs/contracts/m0.md §6.3`): `{e164}@phone.invalid`, in an RFC 2606
reserved domain that can never be registered or delivered to. This keeps one invariant —
every account has exactly one unique addressing key — without inventing a nullable-primary-email
mode that would touch every mail path, every invitation path and every admin listing.

The placeholder is not routable, which matters at exactly one place: organization admission. A
non-member joins an org through a pending invitation naming their primary email, or through a
registered email domain (§6.2 of the contract). Neither can reach `@phone.invalid`. The sign-in
flow therefore accepts an **optional real address** alongside the number. When the caller supplies
one it becomes the account's addressing key but stays unverified until an email verification flow
proves it. A phone-first account may join the tenant's default organization as a member, while an
unverified address cannot satisfy an invitation or email-domain rule for another organization. When
no address is supplied, the account is created with the placeholder and the operator must have the
holder add an address before email-based organization admission. Both outcomes are honest — the
flow never invents an address the user did not give, and it never treats a phone proof as proof of
an email.

### 2. Normalisation is E.164, enforced at the boundary

A number is stored in `account_identifiers.value` as E.164: a leading `+`, a country calling code
and the national number, digits only, no spaces, hyphens or parentheses. `+8613800138000` and
`8613800138000` and `+86 138 0013 8000` are the same identifier; the server normalises before
every read and write, so none of them can hold two accounts.

The existing `sms.rs` normaliser is deliberately looser (it only strips formatting and keeps an
optional `+`) because a verification channel can accept a number it cannot yet attribute to a
country. Identifier normalisation is stricter: a number without a country code is refused with
`400 MONACA_INVALID_PHONE` rather than guessed, because guessing a country code from a bare
national number silently routes a user to the wrong account.

### 3. Verification is required before the identifier is usable

An `account_identifiers` row for a phone is written only after an SMS code was redeemed for that
exact number, and it carries `verified_at`. An unverified phone identifier is never created, so
there is no "pending phone" state to reason about and no way to squat a number.

The SMS channel is fail-closed as it already is: a tenant with no enabled SMS connector cannot
offer phone sign-in at all. `POST /t/{tenant}/verification/sms` answers `503
MONACA_SMS_NOT_CONFIGURED` before a code is minted, so a phone-first tenant must configure a
connector — that is the correct coupling, not an accident.

### 4. Sign-up, sign-in and reset are separate decisions, not one flag

`sign_in_experience` gains `phone_sign_in_enabled` and the existing `sign_up_identifiers` array
accepts `"phone"`. The two are independent:

- `phone_sign_in_enabled` lets an **existing** account with a verified phone identifier sign in by
  redeeming an SMS code. It never creates an account.
- `"phone"` in `sign_up_identifiers` lets an **unknown** number complete a sign-up. It never
  signs in an existing account.

A tenant that wants phone login for its existing user base does not thereby open registration to
every phone number on the internet. This mirrors the existing email behaviour and is the reason
the two switches are separate rather than one `phone_enabled` flag.

### 5. A phone sign-in never merges accounts by itself

When a redeemed phone identifier belongs to an existing account, the flow signs in as that
account. When it does not, and `"phone"` is a sign-up identifier, a **new** account is created.
There is no "attach this number to an account that has a matching email" step, because the two
identifiers carry different proofs and a number's controller is not the email's controller.

Linking a phone to an existing account is an authenticated action in the account centre
(`POST /t/{tenant}/account/phone/verify`), performed by the account holder. This is the only path
that adds a phone identifier to an account that already has one.

### 6. `phone_number` and `phone_number_verified` are OIDC claims, published truthfully

The `id_token` and `/oauth2/userinfo` carry `phone_number` (E.164) and `phone_number_verified`
(`true`, because a phone identifier only exists after verification). Discovery advertises both in
`claims_supported` only when `phone_sign_in_enabled` is on, so a client never negotiates for a
claim this tenant cannot produce.

### 7. `phone_number` is not an email substitute for admin surfaces

Admin account listings, invitations and bulk import remain email-addressed. `POST
/v1/orgs/{org}/invitations` takes an email, and invitation or domain admission requires that email
to be verified. A phone-first account may self-join the tenant's default organization. To use
email-based admission in another organization, its holder must add and verify a real address.
Administrators may also add the account directly. This is stated plainly rather than papered over:
the domestic consumer flow is phone-first, the enterprise admin flow is email-first, and they meet
at the account centre.

## Consequences

- **Positive:** The domestic mobile-first flow becomes possible without a second identity store,
  a second uniqueness domain, or a nullable addressing key. Existing email accounts are untouched
  by the migration. The exclusion in ADR-0003 §1 is overturned deliberately, with the identity
  model written down rather than discovered later in code.
- **Negative / Trade-offs:**
  - `accounts.primary_email` now sometimes holds a non-routable placeholder. Every path that sends
    mail to a primary address must therefore tolerate the `.invalid` domain; the mailer already
    refuses it, and the account centre surfaces "add an email to receive notifications".
  - A phone number is a weaker identifier than an email against SIM-swap and number-recycling
    attacks. Verification on every sign-in (an SMS code, not a stored password alone) is what
    makes the flow safe; a password-only phone sign-in is deliberately not offered.
  - Two normalisers now exist (the loose verification-channel one and the strict identifier one).
    That is intentional and documented, not duplication to be "cleaned up": they answer different
    questions.

## Code & Contract Anchors

- `docs/requirements.md` §3 (`R2-02`), §5 (target market)
- `docs/adr/0003-deliberate-exclusions-and-adr-gate.md` §1, §7
- `docs/contracts/m0.md` §5.6 (`account_identifiers`), §6.1 (interaction endpoints), §6.3
  (verification channels), §6.4 (`claims_supported`)
- `crates/monaca-store/migrations/tenant_64.sql` (re-add the `phone` kind)
- `crates/monaca-server/src/{phone.rs,sms.rs,protocol.rs,account.rs,management.rs}`
- `crates/monaca-store/src/repo.rs` (`account_identifier_*`, `insert_account_with_phone`)
