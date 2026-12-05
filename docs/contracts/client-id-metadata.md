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

- Whether a fetched document may request `client_credentials` (a document anyone can host asking for
  a machine grant is a different risk from a redirect-based login). **Default: no** — only
  `authorization_code` with PKCE.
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
