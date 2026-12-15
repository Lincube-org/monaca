# ADR 0020 — IAM hardening: password lifecycle, application access, MCP

Status: accepted. Supersedes the TLS section of [ADR 0008](0008-ldap-ad-connector.md). Adds the
external MCP registry to the surface [ADR 0019](0019-one-product-three-surfaces.md) describes.

## Context

Four gaps were load-bearing at once, and each had the same shape: the API accepted configuration that
the rest of the system did not honour.

1. A password policy could say "at most N characters long, refuse the last N", but nothing enforced
   expiry, nothing remembered a superseded password, and an administrator could not force a change.
2. An application could not be restricted: every active account in the tenant could sign into every
   client.
3. The LDAP connector refused `ldaps://` and StartTLS outright, because the build had no TLS client.
   The documented workaround was a loopback terminator.
4. There was no way for an agent to reach an external tool server through this deployment, so "MCP in
   our IAM" meant proxying a browser session and hoping.

## Decision

### 1. A password change is a rotation, and it is enforced where it is claimed

`tenant.accounts` gains `password_changed_at` and `password_must_change`; `tenant.password_history`
stores the **previous** PHC strings, most recent first, trimmed to the configured depth. A write path
that replaces a password calls `Store::rotate_password` (current hash into history, new hash in, trim)
and stamps the account. `Store::set_password` is deleted rather than deprecated: it set a credential
without stamping the change, which is exactly the hole the feature exists to close.

Sign-in verifies the password and *then* pauses: if the password has expired under
`password_expiry_days`, or `password_must_change` is set, the interaction records the pending account
and answers `{"password_change_required": true, "interaction": …}` instead of a code. The new
`POST /t/{tenant}/interaction/{iid}/password` consumes that pending account, applies the same
complexity check, refuses a password that matches any stored history hash, rotates, clears the pause
and finishes the sign-in. The pending account is server-side state, never a client claim: an
interaction that did not authenticate the password cannot change one.

`POST /v1/accounts/{id}/password-reset` is the administrative counterpart: it rotates with no history
(the reset is not "the user chose this"), sets `password_must_change`, revokes sessions and refresh
tokens, and appends `account.password_reset`. It is full-tier administrator surface — a `Me` key that
can reset any account's password is a full-tier key wearing a smaller name. The matching
`DELETE /v1/accounts/{id}/mfa` recovery operation also requires full tier: a write-tier operator must
not clear another administrator's second factor and then use a known or reset password.

*Trade-off*: a reused password is rejected with `MONACA_WEAK_PASSWORD`, which is distinguishable from
"too short". That is deliberate. The user is authenticated, the history is theirs, and an unusable
error message would cost more than the signal.

### 2. Application access is an allowlist, evaluated at every issuance path

`tenant.client_access_rules` holds rows of `account | role | org | org_role | group`. **An empty list
means "every active account of the tenant"**; a non-empty list means "only a match". The empty-means-
open rule is what keeps every existing client working and what an operator expects when they clear the
dialog.

`Store::client_allows_account` is the single predicate, and it is called on every path that turns an
account into a code or a token: `authorize`'s session reuse, `complete_sign_in` (which issues the code
for an interactive sign-in and would otherwise be the bypass a first-party client uses),
`approve_interaction`, and `refresh_grant`. The refresh path revokes the presented refresh token before
refusing, because a token whose grant was narrowed must not be replayable. A denial during `authorize`
is `redirect_error(access_denied)`; everywhere else it is `403`.

Membership lookups cross into the org schema, so the predicate takes the token's org id and reads
`org_member_roles` and `group_members` there — the same rows `client_allows_account` is asked about.

### 3. LDAPS and StartTLS are supported, and there is still no skip-verify

`tenant.ldap_connectors` gains `tls_ca_pem`. `ldaps://` wraps the connection before the first PDU;
`ldap://` + `use_start_tls` sends the StartTLS extended request (`1.3.6.1.4.1.1466.20037`) as message
id 1, requires a `success` result **before** shifting the subsequent message ids, and only then
handshakes. A failure at either step is final: no downgrade, no retry in plaintext.

Roots are the supplied `tls_ca_pem` when present, otherwise the compile-time Mozilla bundle
(`webpki-roots`). **This deviates from the plan's `rustls-native-certs`**: the workspace already pins
one rustls stack with `ring`, native certs would add four crates to a lockfile that CI checks with
`--locked`, and a server binary that trusts a well-defined bundle is easier to reason about than one
whose trust depends on the host image. A private CA is configured per connector, which is the case a
directory actually has.

The CA PEM is parsed in this module (split on the BEGIN/END markers, base64-decode, wrap in
`CertificateDer`) rather than through `rustls-pemfile`, for the same lockfile reason; the decoder is
unit-tested and refusal is not silent.

Plaintext `ldap://` with `use_start_tls = false` keeps ADR 0008's loopback-only guard: a remote
plaintext directory is still refused rather than trusted.

### 4. The MCP data plane is a governed proxy with a per-person credential

`/t/{tenant}/mcp/{server}[/{*path}]` is a reverse proxy, not a broker. In order it:

1. verifies a tenant `at+jwt` against the tenant JWKS and checks the **liveness** answer introspection
   gives (account state, session, revoked `jti`) — an authorization decision that outlives a
   deprovisioning is not a decision;
2. reads the JSON-RPC body once: `tools/call` names a tool. A tool absent from `tool_scopes` is
   `403 MONACA_TOOL_UNKNOWN` plus `tool.denied`; a tool whose scopes the token lacks is
   `403 MONACA_INSUFFICIENT_SCOPE` plus `tool.denied`. `initialize` and `tools/list` name no tool and
   pass with the caller's own scopes;
3. presents the caller's own upstream credential — a static header from the sealed set, or an OAuth
   token from the Token Vault, refreshed when it is within 30 seconds of expiry;
4. appends `tool.invoked` **before** forwarding (fail closed: a chain that cannot record the call must
   not make it) and `tool.completed` **after** the response (fail open: the call already happened);
5. strips `authorization`, `dpop`, `cookie` and the hop-by-hop set, then mints `x-monaca-identity`
   (60-second `at+jwt` audienced to the server name) when `identity_mode = jwt`.

The Token Vault is the browser half: authorization-code + PKCE at the provider, `client_secret_basic`
first and `client_secret_post` only after a `401`, state nonce with a ten-minute lifetime, the code
verifier sealed, and the resulting tokens sealed with the tenant DEK. `mcp_upstream_tokens` is keyed by
`(server, account, agent)` with `COALESCE(agent_id, nil)` in the unique index so an agent's own
connection and the human's coexist rather than overwrite.

*Trade-off*: numbers and secrets never leave in a read. `secret_set` and `client_secret_set` are what
the API returns, and a secret is replaced only when the caller names a new one.

## Consequences

- Every password write path now goes through one function; the compiler finds a new caller because the
  old entry point no longer exists.
- An application allowlist that names a role is only as precise as the tenant role model, and a rule
  naming a group is evaluated in the org schema — a rule for an org the token does not belong to never
  matches, by construction.
- `password_history_depth = 0` means "keep nothing", not "keep everything": the default must not
  silently grow a table nothing reads.
- Two new audit actions per MCP call (`tool.invoked`, `tool.completed`) make the proxy's intent and
  outcome visible but double its chain volume. That is the point: the question "did this principal
  reach this tool" now has an answer that survives a mid-flight crash.
- The OpenAPI document gains `servers`, five `securitySchemes` and an explicit `security` array per
  operation, so a generated client knows how to authenticate rather than assuming bearer.

## Code & Contract Anchors

- `crates/monaca-store/migrations/tenant_91.sql` … `tenant_95.sql`
- `crates/monaca-store/src/repo.rs` (`rotate_password`, `password_history_phcs`,
  `client_allows_account`), `src/mcp.rs`
- `crates/monaca-server/src/protocol.rs` (`password_change_required`, `interaction_change_password`),
  `src/management.rs` (`reset_account_password`), `src/mcp_servers.rs`, `src/mcp_connect.rs`,
  `src/mcp_proxy.rs`, `src/ldap.rs`
- `crates/monaca-server/src/routes.rs` (`SECURITY_SCHEMES`, `RESPONSE_SCHEMAS`,
  `operation_security`)
