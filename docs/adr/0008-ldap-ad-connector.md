# ADR-0008: LDAP/AD Connector — Password Passthrough, JIT Provisioning and the Boundaries

- **Status:** Accepted (option 2 chosen; reversible while no connector has shipped)
- **Date:** 2026-12-04
- **Deciders:** Monaca Architecture (\`docs/requirements.md\` R3-02)
- **Depends on:** ADR-0003 (§7 ADR-first gate), ADR-0006 (why group sync is excluded)
- **Blocks:** R3-02

## Context

R3-02 asks for an LDAP/AD connector. Its acceptance is **"AD 用户密码校验透传/JIT 开户；
负向：LDAP 注入、错域名归属被拒"** — password-check passthrough and just-in-time account creation,
with two named negative cases (filter injection, an address outside the connector's domain).

ADR-0003 §7 lists LDAP/AD as a deliberate architectural exclusion and requires a new accepted ADR
**before any code**. So the question is not whether LDAP is possible; it is how little of it can be
built while keeping the security argument complete.

The wire contract is not ours to invent. \`e2e-suite/mocks/ldap.ts\` is the reference server:
LDAP v3 over TCP, \`BindRequest\` with simple authentication, \`BindResponse\` result codes
0 / 49 / 2 / 7, a 1 MiB frame cap, indefinite lengths rejected, StartTLS answered with 53 (the mock
is plain TCP), and a service-bind-then-search-then-user-bind flow. Three scopes are possible:

| | passthrough only | + JIT + display sync | + directory/group sync |
|---|---|---|---|
| verifies the password at the directory | yes | yes | yes |
| creates the Monaca account on first sign-in | no (account must pre-exist) | yes | yes |
| keeps \`display_name\` from \`cn\` | no | yes, read-only | yes |
| maps \`memberOf\` to Monaca groups/roles | no | no | yes |
| new code touching token issuance | none | none | **role resolution must learn a second source** |
| security argument | small but users must be pre-created | small; one write on first sign-in | **large**: a directory attribute would grant permissions |

Option 3 is not a connector change: ADR-0006 makes groups bind org roles, and role resolution runs
at token issuance in \`protocol.rs\`. Letting \`memberOf\` inject roles means a directory compromise
(or a mis-typed mapping) becomes a permission grant, and it creates a second authority over
\`group_roles\` — exactly the drift ADR-0006 §4 exists to prevent. That needs its own ADR; it is not
part of password passthrough.

## Decision

**Option 2: password-check passthrough, JIT provisioning, and a read-only display-name refresh.
No directory write-back, no group/role mapping, no password change, no paging, no referrals.**

### 1. What the connector does

- Resolves the account at the directory: service bind, one \`SearchRequest\` under \`base_dn\`
  using the configured single-equality filter, then **one** simple bind as the resolved DN with the
  password the user presented.
- Creates the local account on first successful sign-in (\`create_account\` with \`password_phc =
  None\`) and returns the same \`AccountRow\` the password path returns, so the existing
  \`finish_sign_in\` tail (MFA, consent, session, audit) is shared rather than duplicated.
- Refreshes \`display_name\` from \`cn\` when the directory's value differs. This is a read of an
  attribute we already fetched; it is not a sync job.

### 2. Where the password goes

The presented password exists for exactly one outbound operation. The rules, each enforced in
\`crates/monaca-server/src/ldap.rs\`:

- **Never logged and never included in an error.** \`LdapError\` carries a result code, not a
  request; the BER frame that contains the password is zeroed after the write.
- **One user bind per attempt.** A failed bind is not retried against a second DN. Retrying turns
  one guess into many DN probes and is a user-enumeration oracle. The DN comes from the search,
  and a failed search ends the attempt.
- **An empty password is never sent.** An LDAP simple bind with an empty password means anonymous
  or unauthenticated on real servers; sending it would authenticate nobody and could be read as a
  successful anonymous bind. Empty means refused before any socket is opened.
- **Not cached.** There is no credential cache, and the connector stores only the *service*
  account's password, sealed (below).

### 3. Failure policy: fail closed, and make local fallback impossible

If a connector owns the domain and the directory is unreachable, **the user cannot sign in with a
local password**. There is no silent fallback: an outage must not become a credential-downgrade
window in which a stale local hash keeps working while the directory is down.

Two mechanisms, not one:

1. The routing check runs **before** the local Argon2 verification, and only the "no connector owns
   this domain" outcome falls through to it. "Unreachable", "disabled", "refused" and "wrong
   domain" are all terminal for that attempt.
2. A JIT-created account has **no \`tenant.credentials\` row at all** (\`password_phc = None\`), so
   even a future code path that reached the local verifier for it would find nothing to verify
   against. The fallback is impossible, not merely unlikely.

The user always sees one response — \`401 invalid_credentials\` — so the difference between "bad
password" and "directory down" is not an oracle. The distinction lives in \`LdapAuthOutcome\` and in
the audit event's \`reason\` field, which only the tenant's administrators can read.

### 4. Domain ownership

\`ldap_connectors.domain\` is \`NOT NULL UNIQUE\`: one address domain belongs to one connector, and
the INSERT is the claim. There are two checks, because there are two ways to be wrong:

- **Routing:** a sign-in for \`alice@corp.example\` looks up the connector whose \`domain\` is
  \`corp.example\`; an address at a domain no connector owns is *not* an LDAP sign-in. This is the
  acceptance negative.
- **Identity:** the search may return an entry whose \`mail\` attribute is \`alice@other.example\`
  (a directory that holds several domains). If the resolved address's domain differs from the
  connector's \`domain\`, the attempt is refused with \`403 MONACA_SSO_DOMAIN_MISMATCH\` and **no
  account is created**. A connector may only vouch for the domain it owns.

Both checks live in \`ldap.rs\`; the store lookup is \`ldap_connector_for_domain\` and the schema's
\`UNIQUE\` is what makes it unambiguous.

### 5. LDAP injection

The filter is **built from user input only through a strict RFC 4515 escaper**: \`\\\` → \`\5c\`,
\`*\` → \`\2a\`, \`(\` → \`\28\`, \`)\` → \`\29\`, NUL → \`\00\`; every other character, including
UTF-8, passes through. The stored \`user_filter\` is a template with exactly one \`{email}\`
placeholder and a deliberately narrow grammar: one equality assertion \`(attribute=<prefix>{email}<suffix>)\`,
with no other filter syntax in the literal parts. At runtime the substitution is re-parsed by a
strict equality parser that rejects an unescaped \`(\`, \`)\`, \`*\` or NUL, then encoded into BER —
so a candidate such as \`alice)(|(uid=*)\` becomes a single assertion value and can never become a
filter operator or a second assertion. The escaper, the parser and the rejection cases are pure
functions with unit tests; no server is needed to prove the negative.

A general RFC 4515 parser (\`& | !\`, substrings, extensible match) is deliberately not built: every
operator added is injection surface that must be parsed and tested, and a single equality against
the login attribute is enough for AD (\`userPrincipalName\`, \`sAMAccountName\`, \`uid\`, \`mail\`).
A deployment that needs \`objectClass\` narrowing gets it by choosing a more specific attribute, not
by sending us a grammar.

### 6. TLS: refuse what we cannot protect; plaintext only to loopback

**This build has no TLS client it can reach.** The workspace deliberately pins one rustls stack
(through \`sqlx\`/\`reqwest\`/\`lettre\`), but \`monaca-server\` has no direct \`rustls\`/
\`tokio-rustls\` dependency, and this feature may add none. Implementing TLS by hand is not an
option; neither is a "skip certificate verification" flag — this repository has no such escape
hatch anywhere, and this ADR does not create the first one.

So the connector does the only honest thing:

- \`ldaps://\` is **refused at configuration time** (\`400\`), never downgraded to plaintext.
- StartTLS is **refused**, both when a connector is created with \`use_start_tls = true\` and at
  connect time if such a row exists (the column defaults to \`true\` precisely so a row written
  outside the API fails closed instead of silently going plaintext).
- \`ldap://\` is accepted **only to a loopback host** (\`127.0.0.0/8\`, \`::1\`, \`localhost\`).
  Any other plaintext endpoint is refused at configuration and again before connecting, so a
  password never crosses a network in the clear.

The supported production shape is a **local TLS terminator** (stunnel, or an equivalent sidecar)
listening on loopback, verifying the directory's certificate against the system trust store, and
forwarding plain LDAP to us. Certificate verification happens in the component that actually speaks
TLS; we never claim to verify a certificate we never see. When a TLS stack is linked later, the
follow-up is small: drop the loopback refusal and verify with the same roots every other connector
uses — that is a separate decision because it adds a dependency.

### 7. Search is required, and it is deliberately minimal

An email cannot be turned into a bind DN in general: AD's DN depends on the site's OU layout, and
the reference directory proves it (\`uid=alice,ou=users,...\` vs \`mail=alice@monaca.test\`). So a
\`SearchRequest\` is required. It is one request: base \`base_dn\`, scope \`wholeSubtree\`, size limit
2 (so "two matches" is detectable and refused as ambiguous), one equality filter, two attributes
(\`email_attribute\` and \`cn\`). No paging, no referrals, no controls; a response that needs any of
those is a directory we have not designed for and it fails closed.

### 8. The bind credential is sealed, not hashed

\`bind_password_sealed\` is AES-256-GCM under the tenant DEK (\`monaca_crypto::seal\`,
\`AppState::tenant_dek\`). It is sealed rather than hashed because the server must **replay** it to
the directory; a hash is one-way and useless here. Sealing means a database dump cannot bind as
the service account, and the same \`open_tenant\` path (which also handles the KEK rotation) is used
for every other stored secret. The API never returns it; a read shows \`has_bind_password: true\`
only.

## Consequences

- **Positive:** The smallest surface that satisfies R3-02. The password path, session, MFA, consent
  and audit are the existing ones, so there is exactly one sign-in tail. The two named negatives are
  provable without a directory: injection by pure-function tests, wrong domain by a lookup plus the
  entry's \`mail\` check. A directory outage cannot silently re-enable local passwords.
- **Negative / Trade-offs:**
  - **No TLS in-process.** Production requires a loopback TLS terminator; an operator who expects
    \`ldaps://\` in the connector will be refused, loudly, with the expected shape in the error.
  - **No group/role sync.** A customer that expects AD groups to grant Monaca roles will not get
    that here; it needs an ADR that extends ADR-0006, not a connector setting.
  - **One filter assertion.** Directories whose lookup needs a conjunction will need a follow-up
    that parses a small, tested grammar.
  - **No paging.** A base DN with more than two matching entries is refused rather than paged; the
    filter must identify one person, which is also what makes authentication safe.
  - **Login names vs addresses.** The dedicated sign-in endpoint takes the name the user typed
    (\`uid\`/\`sAMAccountName\`), while the hosted sign-in hook has an email. A connector's template
    is filled with what the caller submitted; a deployment picks the login style its directory uses.
  - **Local lockout counters** apply to accounts that have a local hash. A JIT account has none, so
    brute-force throttling for it is the directory's own lockout policy plus the per-IP gate, not
    \`login_failures\`. This is recorded, not hidden.
- **Open question for the decider:** whether a future TLS follow-up should also allow
  \`ldaps://\` to non-loopback hosts with the repository's standard trust roots. Recommendation:
  yes, behind the same ADR review, and never with an "accept invalid certificates" switch.

## Code & Contract Anchors

- \`docs/requirements.md\` R3-02, §6 验收总则
- \`docs/adr/0003-deliberate-exclusions-and-adr-gate.md\` §7
- \`docs/adr/0006-group-membership-and-role-binding.md\` (why group sync is a separate decision)
- \`crates/monaca-store/migrations/tenant_72.sql\` (\`tenant.ldap_connectors\`)
- \`crates/monaca-store/src/ldap_connectors.rs\` (row, CRUD, \`ldap_connector_for_domain\`)
- \`crates/monaca-server/src/ldap.rs\` (BER client, RFC 4515 escaping, handlers, \`verify_password\`)
- \`crates/monaca-server/src/protocol.rs\` \`sign_in\` (the routing hook; wiring is a manifest edit)
- \`e2e-suite/mocks/ldap.ts\` (the wire contract this client is tested against)
