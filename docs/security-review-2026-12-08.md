# Security review — status as of 2026-12-09

The review of `feat/m2-o2-dcr` (now `main`) listed 15 findings. This file is the running
answer to it: what is fixed, what is partial, what is untouched, and how to check each one.

Nothing here is a claim that the platform is ready. Two of the P1 items are explicitly partial, and
the P2 list has not been started.

## A note on the first three fixes

P0-1 and P0-2 were not only code defects — the probes that "verified" them **asserted the vulnerable
behaviour as correct**. `mtls-client.sh` sent `x-client-cert-sha256` and reported success, which is
the forgery the review describes. Those probes were rewritten to assert the refusal instead.

## P0

| # | finding | state | evidence |
|---|---|---|---|
| 1 | mTLS trusts a forgeable header | **fixed** | gateway deletes `x-client-cert-sha256` (`apps/gateway/src/proxy.ts`); server drops it unless the peer is a trusted proxy (`crates/monaca-server/src/client_ip.rs`, `routes.rs`). With no proxy configured, mTLS client auth is inert, not forgeable. `scripts/probes/mtls-client.sh` asserts the forgery is refused. |
| 2 | mTLS-bound token not verified at the resource | **fixed** | `crates/monaca-server/src/oauth.rs` checks `cnf.x5t#S256` at UserInfo; a malformed claim is refused rather than skipped. |
| 3 | production switches are not fail-closed | **fixed** | `crates/monaca-server/src/config.rs`: `MONACA_ENV` is an enum whose unknown spellings are refused before the listener binds; production requires https (loopback exempt), forbids superuser tenant pools, forbids disabling org-role enforcement, forbids `MONACA_ALLOW_PRIVATE_OUTBOUND`. **Correction (2026-12-09):** the gateway's refusal of `MONACA_DEV_PROXY` in production was withdrawn. It treated a topology switch as a dev flag; with no edge routing, turning it off left the public origin with no `/t/*`, `/v1/*` or `/.well-known/*`, and the first production deploy of the refusal crash-looped the gateway (502 until the previous image was restored). The restriction moves to the M1 edge split. |

## P1

| # | finding | state | evidence / remaining |
|---|---|---|---|
| 3 | a revoked grant can still exchange | **fixed** | `token_exchange_grant` resolves the grant and refuses revoked/expired; the child keeps `grant_id`. |
| 4 | UserInfo does not check `aud` | **fixed** | accepts the tenant issuer, the UserInfo endpoint and the management audience — the third because a console session belonging to a tenant administrator is minted with it. Everything else is refused. |
| 5 | `email_verified` always true | **half fixed** | UserInfo computes it from `account_identifiers.verified_at` for the address being published. **Still open:** the id_token carries no `email_verified` while discovery advertises the claim, so a relying party that reads the id_token learns nothing and one that reads UserInfo learns the truth. Closing it needs the flag on the account row the four minting sites already hold — an attempt that queried the store inline was reverted rather than folded in. |
| 6 | API-key scope ceiling covers only two families | **partial** | families enforced: clients, orgs, scim, hooks, api-keys, audit, agents, domains. Not yet: connectors, roles, custom fields, message templates, resources, groups, email connectors. |
| 7 | SSO/SAML callbacks are not browser-bound | **partial** | OIDC SSO and the SAML ACS both mint and check a state cookie; the acceptance walk-through carries it. **Still open:** PKCE for the OIDC federation (needs a verifier column on `sso_states`). |
| 8 | business writes succeed when the audit append fails | **partial** | ten paths now write the row and the event in one transaction: account create, account delete, account suspend/reactivate, account profile update, webhook create, webhook delete, webhook secret rotation, client create, client update (all fields including the pin, the key set and the back-channel URI). The rest of the management surface still commits first and logs a warning — including `update_account` and `update_client`, which each change several fields and need a decision about what one event means before they can be folded in. **This is the largest remaining item.** |
| 9 | client-metadata DNS rebinding / webhook SSRF | **partial** | `crates/monaca-server/src/outbound.rs` resolves once, refuses non-public addresses and pins the connection; the client-metadata fetch uses it. The webhook screen was attempted and **reverted** (rounds 12–13) because the acceptance harness points webhooks at a loopback mock; it returns when the harness can configure that explicitly. |
| 10 | `MONACA_ENV` unknown values fall back to dev | **fixed** | folded into P0-3. |

## The rule for partial updates (P1-8, written before the code)

Two handlers remain, `update_account` and `update_client`, and both change several fields in one
request. They cannot be folded in until the question "what is one event?" is answered, so here is the
answer this repository will follow:

**One request, one event.** A `PATCH` that changes a display name and an avatar produces a single
`account.updated` event whose payload lists the fields it touched. Per-field events were rejected:
they would make the log read as several separate administrative acts when an operator performed one,
and they multiply the rows an auditor has to reassemble.

**The event is written in the same transaction as the writes it describes.** If the writes land, the
event lands; if the event cannot be written, the writes are rolled back. The payload names what
changed, because a bare `account.updated` tells an auditor nothing they cannot already see.

**A request that changes nothing writes nothing.** `PATCH` with the current values is a no-op, not an
event: an audit trail full of "changed X to X" is a trail nobody reads.

Consequences for the two handlers: each needs one store method that takes the *patch* (not four
independent setter calls), applies it, and appends the single event. That is a new method rather than
a wrapper around the existing setters, which is why it is a separate piece of work and not a
mechanical repetition of the seven paths already converted.

### What is still on the old shape

`update_account` profile fields (display name, username, avatar), `update_client` (name, scopes,
redirect URIs, CORS, custom CSS, JWKS, TLS pin, back-channel URI), and the remaining management
surface: roles, connectors, custom fields, message templates, resources, groups, email connectors,
control-database domains. Each is a candidate for the same method; none is close to the guarantee the
seven converted paths now have.

## P2 (untouched)

11. The MCP demo module does not consume the revocation stream.
12. Webhook, sync-hook, back-channel and generic SSO URLs share no outbound policy.
13. Hook enrichment can inject security-meaningful claims (`grant_id` is not reserved).
14. The BFF session store is a single-process map.
15. The generic OIDC connector does not validate issuer/audience/id_token.

## How to check this file

- P0/P1 items 3–5: `grep` the named file for the comment that explains the rule; each one states
  why the code is shaped that way.
- The families: `grep ManagementFamily crates/monaca-server/src/management.rs`.
- The transactional paths: `grep -n "_audited" crates/monaca-store/src/repo.rs`.
- Deployment and browser checks: `scripts/probes/verify-deploy.sh` (30 suites) and
  `scripts/probes/browser-suite.sh` (5 probes).
