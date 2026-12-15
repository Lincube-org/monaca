# ADR 0021 — Self-service organization admission

Status: accepted.

## Context

The authorize request can name any active organization. The previous sign-up path created an
account and inserted it into that organization directly, which let an unauthenticated caller bypass
the invitation and verified-email-domain rules used for every other join.

An email address is an admission credential only after Monaca has verified it. Tenants may disable
email verification for default-organization registration, so a new account's addressing email must
remain unverified in that flow.

## Decision

- Open self-service registration may join the tenant's default organization as a member.
- Registration into another organization requires a verified email and either a live invitation for
  that address or a registered email domain.
- The server checks admission before consuming the sign-up verification code or creating the
  account. If an invitation is revoked between the check and membership write, it removes the newly
  created account when the membership write is refused.
- Creating an account without email verification stores the email identifier with `verified_at`
  unset. Phone-first registration follows the same rule because an SMS proof does not prove an
  email address.

## Consequences

An authorize parameter can select an organization's sign-in flow but cannot grant membership.
Default-organization registration stays available, and users joining another organization must
prove the email address that the invitation or domain rule names.
