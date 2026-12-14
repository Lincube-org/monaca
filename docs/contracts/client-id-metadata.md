# Client ID Metadata Documents — contract (R1-10)

Status: **draft** — defines the shape R1-10 is blocked on.

## What this is

A client identifier may be an **https URL** instead of a registered `client_id`. When it is, the
authorization server fetches that URL, reads a client-metadata document, and uses it in place of a
database row. The feature exists so that a self-hosted client can be onboarded without an operator
copying settings into a console.

## The document

JSON, UTF-8, following the same field names a dynamic registration request uses (`redirect_uris`,
`client_name`, `grant_types`, `response_types`, `token_endpoint_auth_method`, `scope`). Two
additions:

| field | rule |
|---|---|
| `client_id` | must be **exactly** the URL it was fetched from — a document that names a different id is a different client |
| `redirect_uris` | every entry must be an https URL on the **same host** as the document |
| `scope` | may not contain `monaca:admin` or a `monaca:admin:*` scope; those are never self-service client grants |

Metadata clients are public third-party clients. They always require user consent and may use only
`authorization_code` and `refresh_token`; `client_credentials`, device, CIBA and token exchange are
refused even when listed by a document. The token endpoint enforces this from the URL-shaped client
identifier, so ignoring a document's unsupported grant metadata cannot widen its authority.

The second rule is the security-relevant one. Without it, anyone who can host a document can claim
someone else's redirect target.

## Fetch rules

- **https only.** No `http`, no other scheme.
- **No redirects.** A 3xx is a failure: following one lets a harmless-looking id resolve to a
  document at a host the operator never approved.
- **Public addresses only.** The resolved IPs are checked before the request; loopback, link-local
  and private ranges are refused. This is the SSRF boundary — the same rule that already governs
  the workload-trust JWKS fetch (ADR 0009).
- **Bounded**: connect and read timeouts, a maximum body size.
- **Cached** for a bounded TTL, keyed by URL; the cache is what makes a busy client cheap, and the
  TTL is what makes a bad document expire.

## Failure modes, in the order they are checked

1. Not https → `invalid_client`.
2. Host resolves to a private address → `invalid_client`, and the reason is **not** echoed to the
   caller (it would be a probe oracle).
3. Redirect, timeout, non-200, oversized body → `invalid_client`.
4. Malformed JSON or a mismatched `client_id` → `invalid_client`.
5. `redirect_uris` on another host → `invalid_client`.

Every failure is `invalid_client`, with the detail logged for the operator and **not** returned: an
error that distinguishes "private IP" from "404" tells an attacker which URLs exist internally.

## What this contract does not decide

- Whether the document may be *pinned* by an administrator to stop it changing. Deferred.

## Verification plan

1. A document served over https with a matching redirect URI → the client authenticates.
2. The same document with a `redirect_uris` entry on another host → refused.
3. A `client_id` that is http → refused without any request being made.
4. A `client_id` pointing at a loopback address → refused, and **no connection attempt** is made
   (verified by the fact that nothing is listening).
5. A URL that redirects → refused.
6. A cached document whose server has since gone away still works until the TTL expires, then fails.

Cases 3 and 4 are the ones worth writing down: they are about requests that must **not** happen, and
a test that only checks the response code would pass even if the server had dutifully tried.
## Amendment after reading the schema: materialize, do not synthesize

The first draft of the implementation plan was going to build a `ClientRow` in memory from the
fetched document and hand it to the existing checks. Reading the schema shows that cannot work:
**`tenant.clients` has no `redirect_uris` column** — redirect URIs live in `tenant.redirect_uris`,
keyed by the client's row id (`repo.rs:5509`). A synthesized row would carry no redirects, so the
redirect check would reject every metadata client.

**Decision: the first use of a metadata client materializes it.** The fetched document is written
into `tenant.clients` and `tenant.redirect_uris` (and refreshed when the TTL expires), and from
then on the ordinary resolution path serves it.

The reasons this is better than a second code path:

- **Every existing check keeps working unchanged** — redirect matching, PKCE, grant types, secret
  handling. A parallel reader of the document would have to re-implement each one, and the two
  implementations would drift.
- **There is one place where a client exists**, so revocation, listing and audit do not need to
  know that some clients come from a URL.
- **A refresh is an update, not a new concept**: the same TTL that bounds staleness bounds how long
  a removed redirect URI keeps working.

**What this costs, stated rather than hidden.** A fetched document writes rows in the tenant's
schema, triggered by an unauthenticated request. That needs: a rate limit on the fetch (there
already is one on `authorize`, keyed by `client_id`), a bound on how many metadata clients a tenant
may hold, and a marker on the row recording that its source is a URL so an administrator can see
why it exists and what will overwrite it.

