# ADR 0009 — Workload identity federation (R4-06)

- **Status:** proposed. Nothing below is implemented yet.
- **Requirement:** R4-06, P1. Acceptance: an external OIDC token is verified and exchanged for a
  restricted agent token; negative cases are a wrong `iss`, a wrong `aud`, and an expired token.

## Context

Agents today authenticate with a `private_key_jwt` assertion signed by a key the tenant registered
(`crates/monaca-server/src/protocol.rs`, `authenticate_client`). That assumes a human provisioned the
key. A CI job on GitHub Actions, a pod in Kubernetes, or a cloud function has no such key: it has a
**short-lived OIDC token issued by its platform**, and the platform publishes the signing keys at a
well-known JWKS URL.

RFC 7523 section 2.1 defines the grant that turns such a token into an access token:
`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with an `assertion`. This ADR fixes what
the assertion must prove and what the resulting token may do.

## Decision

### 1. Trust is per `(issuer, audience)` and names exactly one agent

`tenant.workload_trust` (migration `tenant_77`):

| column | meaning |
|---|---|
| `id` | row id |
| `issuer` | the exact `iss` the platform stamps, e.g. `https://token.actions.githubusercontent.com` |
| `jwks_uri` | where the platform publishes its signing keys |
| `audience` | the `aud` this deployment expects; a token minted for another audience is refused |
| `agent_id` | the `tenant.agents` row the exchange impersonates |
| `scopes` | the ceiling of what the minted token may carry |
| `enabled` | an operator switch; a disabled row refuses before any verification |

`UNIQUE (issuer, audience)` — two rows for the same pair would make the mapping ambiguous.

**One row names one agent.** A platform token is not a user; it must not be able to *choose* an
agent at exchange time, or any workflow in the org could impersonate any agent. The agent is a
property of the trust relationship, which an administrator writes down once.

### 2. The assertion is verified before anything is read from it

Order matters and mirrors the JAR work (R1-07):

1. resolve the row by the **unverified** `iss` — an unknown issuer is `invalid_grant`, never a
   network fetch (otherwise the endpoint is an SSRF probe);
2. reject a disabled row;
3. `monaca_crypto::verify_jws(assertion, &jwks, "JWT")` against the issuer's published keys,
   fetched with the same bounded, cached client the social connectors use;
4. only then check `aud` equals the configured audience, `exp > now`, and `nbf/iat` within a small
   skew;
5. mint an agent token whose `scopes` are the **intersection** of the row's ceiling and the
   request's `scope`, and whose subject is the configured agent.

A failed step is `invalid_grant` with no detail about which check failed — the same reasoning as
`refuse_mfa_code`: the caller learns that it failed, not how close it was.

### 3. What the minted token is not

It carries no user identity, no refresh token, and no `org` beyond the agent's own. It is an agent
token: the audit chain records the exchange (`workload.federated`) with the external `iss`/`sub`,
so the platform identity behind an action survives in the log even though the token does not carry
it.

## Alternatives rejected

- **Let the caller name the agent in the request.** Any workflow with a valid platform token could
  impersonate any agent in the tenant; the trust row exists precisely to remove that choice.
- **Fetch the JWKS URL named by the token's `jku`.** That is an SSRF primitive with a signed
  wrapper. The URL comes from the tenant's configuration only.
- **Map by `sub` pattern (`repo:org/repo:*`).** Needs a matching language and a policy engine; the
  one-row-one-agent model covers the GitHub/K8s case without inventing either.

## Verification plan

A local mock issuer (Bun server) that publishes `/jwks` and signs assertions:

1. a valid assertion exchanges for an agent token; the token carries the agent's `sub` and only the
   scopes in the row's ceiling (request a wider scope; assert the excess is dropped);
2. `iss` from an unregistered issuer → `invalid_grant` and **no outbound fetch**;
3. `aud` for another deployment → `invalid_grant`;
4. `exp` in the past → `invalid_grant`;
5. a disabled row → `invalid_grant` before any JWKS fetch;
6. a token signed by a key not in the JWKS → `invalid_grant`.

Cases 2 and 5 are the security-relevant ones: neither may produce a request to the network.
## Implementation map (written before the code, not after)

The exchange touches six files. The list below exists because the last change of this shape
(R1-05) took three rounds: the second and third bugs were only visible once the whole chain ran,
and no unit test covered it. Read this before editing.

1. **`crates/monaca-oidc/src/token.rs` — the grant type.** `GrantType` at `:68`, its `Display` at
   `:91`, and the parse table at `:103`. Adding `JwtBearer` means touching **all three** and then
   every `match` that is exhaustive over it (`:261` and `:274` today). Missing one is a compile
   error, which is the good outcome; missing a `Display` arm is a silent `unreachable`.
2. **Same file — the assertion field.** `TokenForm`/`TokenRequest` already carry `client_assertion`
   (`:147`, `:185`); the jwt-bearer grant uses a plain `assertion` member instead. Add it beside
   the existing one rather than reusing `client_assertion`: they authenticate different things
   (a client vs. a workload), and conflating them will eventually let one pass as the other.
3. **`crates/monaca-server/src/protocol.rs:4046` — the dispatch.** One new arm calling
   `workload_token(...)`. Do not route it through `agent_token`: that function starts by parsing
   `client_id` as an `AgentId` (`:4767`), which is exactly the choice this grant must not offer.
4. **The new `workload_token`.** Resolve the trust row from the **unverified** `iss`
   (`base64url` decode the payload only, no signature check yet). Unknown issuer or `enabled =
   false` → `invalid_grant`, **no outbound request**. Then fetch the JWKS from `row.jwks_uri` and
   `verify_jws`. Only then check `aud`, `exp` and `nbf`. A failed step reports `invalid_grant` with
   no detail, like `refuse_mfa_code`.
5. **A generic JWKS fetch.** `AppState::google_jwks` (`state.rs:483`) is the only fetch-with-cache
   in the tree and it is Google-specific (`config.rs:389` builds its URL). Generalise it into
   `jwks_at(url)` keyed by URL, keep the same bounded timeout, and let the Google path call it.
6. **Minting.** The tail of `agent_token` (`:4800`-`:4930`) already builds the agent token, its
   `act` claim and its audit row. Factor that tail into a `mint_agent_token(...)` both grants call.
   Do not copy it: two minters will drift, and the one that drifts will be the one without the
   audit row.

**Verification is the six cases in the plan above**, and cases 2 and 5 are the ones that matter:
an unregistered issuer and a disabled row must produce **no request to the issuer at all**. The
mock issuer logs every hit, so the assertion is a log line that must not exist.
## Correction after reading `agent_token` to the end

The design above says the trust row carries a scope ceiling and the exchange mints an agent token.
Reading `protocol.rs:4841` shows that is **not how agent tokens work here**: after authenticating,
`agent_token` requires `authorization_details` to name a `monaca_grant`, and the token is minted
against that grant (`GrantId::parse`, `store.grant(...)`). A bare scope list is not enough — an
agent token in this product is always **grant-scoped**, not scope-scoped.

So the trust row is wrong as specified. It must name the grant the exchange may use:

| column | before | after |
|---|---|---|
| `agent_id` | the agent it impersonates | unchanged (the grant names the agent too) |
| `scopes` | scope ceiling | **dropped** — the grant already fixes resource and scopes |
| `grant_id` | — | **added**: the `grnt_…` the minted token is bound to |

Two consequences worth writing down before the code:

1. **The administrator's choice is narrower than it looked**, and that is the right direction: a
   workflow can only ever receive the permissions of one pre-existing grant. No new authority is
   created by federating.
2. **A revoked grant revokes the federation** with no extra work — `store.grant(...)` is the same
   lookup every other agent token goes through, so revocation is not a second mechanism to test.

The mapping step in the plan therefore becomes: resolve the trust row, verify the assertion, then
delegate to the same grant lookup `agent_token` uses. That also makes the minting reuse in step 6
almost mechanical: the only difference from a `private_key_jwt` agent is **who proved the caller's
identity**, not what the token may carry.


