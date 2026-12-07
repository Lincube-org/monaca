# Probes

Every row marked 「已实现」 in `docs/requirements.md` is supposed to have re-runnable evidence.
These scripts are that evidence. CI passing is not evidence — it says the code compiles and the unit
tests pass, not that the feature works against a real database and a real HTTP surface.

## How to run one

Each `*.sh` is self-contained: it bootstraps a demo tenant into a throwaway PostgreSQL, starts the
server on `127.0.0.1:18081`, exercises the feature, and prints `PASS`/`FAIL` lines. They are written
to run inside a container that has the server binary and the database on the same network.

The `*.ts` files are Bun scripts that do the part curl cannot (JWS verification with WebCrypto).

## Index

| probe | requirement | what a green run proves |
|---|---|---|
| `account-merge.sh` | R3-06 | merging moves credentials, grants, agent ownership and the absorbed address onto the survivor; the absorbed account disappears; the merge is recorded as `account.merged` |
| `audit-checkpoint-verify.sh` + `.ts` | R6-06 | a checkpoint JWS verifies against the published `public_jwk`; a changed `through_seq` does **not** verify; a foreign key does not verify |
| `audit-throughput.sh` | R6-06 | the audited-write rate before any optimisation (the number the ADR had to argue against) |
| `audit-throughput-sweep.sh` | R6-06 | the concurrency sweep that **refuted** the batched-sealing premise: reads without audit plateau at the same ~350/s |
| `delegation-graph.sh` | R6-06 | a new agent appears as a node, its grant as a root edge (`from` is null), and a revoked grant stops being an edge |
| `instance-authorization.sh` | R5-02 | five decisions: absent policy denies, a matching policy allows, a malformed policy denies, removing it turns allow into deny, and a credential without management access never reaches the policy |
| `client-id-metadata.sh` | R1-10 | a loopback `client_id` is refused **and no connection is made** (a listener proves it by recording the self-check connection and no other), `http://` is refused, an unknown opaque id is refused |
| `multi-instance-edge.sh` + `.ts` | R12-04 | one sign-in completes across two server processes behind a non-sticky edge: authorize on one, password sign-in on the other, code redeemed on a third hop |
| `revocation-propagation.sh` | R12-06 | an API key revoked on instance A is refused by instance B on the **first** attempt, with no waiting |
| `cleanup-demo-fixtures.sh` | — (ops) | lists (and with `--apply`, deletes) the social connector, SSO provider and custom domain the acceptance suite left behind. Dry run by default; accounts are listed but never deleted, because a fixture account and a person's account look identical from the outside |
| `verify-export.mjs` | — (product) | re-verifies an audit export with nothing but the file and the published rule: RFC 8785 canonical JSON, sha256 over `prev_hash_bytes ‖ jcs(event)`, the trailer's byte digest, and the manifest's own claim. Sharing no code with the server is the point. Tamper with one byte and five checks fail. |
| `signout.mjs` | — (product) | signing out all the way: the gateway session, the provider's session, and the next visit asking for a password. "Sign out" is a security boundary; it was broken once and this is what caught it. Needs Chrome. |
| `saml-signin.sh` | — (product) | a synthetic IdP, a signed assertion, a session: the only end-to-end evidence the SAML SP path has. Needs `openssl` and `xmlsec1`; exits 3 (SKIP) when either is missing, so it is not in the deploy sweep. |
| `mfa-policy.sh` | — (security) | a `mandatory` policy stops the sign-in at enrollment (and names the factor), issues no code, and `user_controlled` gives the code back. Its trap restores the policy. |
| `session-idle.mjs` | — (security) | the tenant's idle timeout ends the session: sign in, stay idle past it, and the sign-in page comes back. Browser-only, because nothing in the HTTP surface distinguishes a live session from an expired one without following the redirects. Run it with the timeout set to a few seconds. |
| `sign-in-toggles.sh` | — (product/security) | switching password sign-in or registration off actually refuses them, with the rule named in the error, and switching them back on restores the flow. Its trap restores the six flags it read — a failed run must not leave sign-in disabled. |
| `mtls-client.sh` | — (security) | **R1-08 / RFC 8705.** Registers a client with a certificate fingerprint pinned, authenticates with it (no secret), and asserts the token carries `cnf.x5t#S256` equal to that fingerprint. Another certificate, and no certificate, are both `invalid_client`. |
| `scim-groups.sh` | — (product) | **R3-01, the group half.** With a key bound to the organisation: create a group with a member, `GET /Groups/{id}` returns it, `PATCH` removes the member, `DELETE` answers 204. The first run of this probe found that `GET /Groups/{id}` answered **405** — the same gap Users had. |
| `request-object.sh` | — (security) | **R1-07 / RFC 9101.** A client with a registered JWKS accepts a correctly signed request object; another key, an unsigned object naming an unregistered redirect URI, and a wrong `iss` are all refused — and the unverified object's redirect URI is never used. |
| `internal-mtls.sh` | — (security) | **R11-05.** Asserts the shared-secret gate (correct / wrong / missing) and reports the certificate-pinning posture; when `MONACA_INTERNAL_CLIENT_CERT_SHA256` is set it also asserts that a missing or unpinned fingerprint is refused. The decision itself has unit tests in `internal.rs`. |
| `admin-families.sh` | — (security) | **R5-03 / ADR 0010.** Mints three keys — `monaca:admin:clients`, `monaca:admin:orgs`, `monaca:admin` — and asserts each reaches its own family and is refused the other. A narrowed key that can also write outside its family turns "least privilege" into a label. |
| `hygiene.sh` | — | **Runs last.** Checks the seven collections a probe touches plus agents for a **live** row whose name carries probe/tour/ui/enc shapes. Revoked rows are reported as history rather than residue. Three probes and one UI-tour assertion once left rows behind; this is what notices now. |
| `saml-encrypted.sh` | — (security) | **R4-04's positive case.** Generates two RSA pairs, registers the SP key and reads the certificate back, signs an assertion, encrypts it to the SP certificate (AES-256-CBC + RSA-OAEP), signs the Response envelope too, and asserts the ACS answers with a **code redirect** and a JIT account — then repeats it encrypted to a **third** key the SP does not hold and asserts the refusal. |
| `hooks.sh` | — (security) | a `pre-sign-in` hook stops a **correct** password (403 `MONACA_HOOK_DENIED`, with the hook's own reason kept out of the reply and put in the audit trail), an answer that decides nothing counts as a failure, and an outage follows `fail_closed`/`fail_open`. |
| `custom-domain.sh` | — (security) | a tenant hostname: the DNS challenge, a **real** lookup that fails when the record is absent, activation refused before verification (409), duplicate and malformed names refused, case normalised, revoke. |
| `scim.sh` | — (product) | SCIM 2.0 discovery, create, **GET by id** (the call that made Okta retry creates when it was 405), the filter rule, PATCH deactivation, and the organisation-bound rule for groups. |
| `ldap-signin.sh` | — (product/security) | an LDAP bind signs in, a wrong password is refused, a **directory that is down fails closed** with no local-password fallback, and an address outside the connector's domain is untouched. Needs `slapd` and `ldapadd`; SKIPs without them. |
| `sso-oidc.sh` | — (product) | an OIDC single-sign-on round trip: stub provider → redirect → callback → code → just-in-time account. Also records why the stub runs on the host network (a container-namespace stub is unreachable from one side or the other). |
| `rate-limit.sh` | — (security) | the gate closes at the configured count, the refusal carries `Retry-After`, another endpoint class is unaffected, and restoring the defaults lifts it. Runs **last** in the sweep because it throttles the token endpoint everything else uses. |
| `bulk-import.sh` | — (product) | a dry run creates nothing, the same idempotency key does not duplicate the work, and an **export can be fed straight back** — the recovery path an operator has depends on it. |
| `account-merge.sh` | — (product) | two accounts become one, the absorbed one stops existing, and the merge is audited — with the self-merge refusal tested too, because a silent no-op would look like success. |
| `api-key-roundtrip.sh` | — (security) | a machine credential works, cannot exceed its access, and **stops working on rotation** — a key that survives rotation means the leaked copy is still valid. |
| `message-template.sh` | — (product) | an override reaches the delivered mail, and removing it restores the built-in copy. Also documents the two operations that look alike: `DELETE` removes an override, `POST …/restore` re-seeds a built-in row deleted with `?builtin=true`. |
| `resource-scopes.sh` | — (product) | a token's `aud` is the resource indicator, its scopes are the ones the client registered, and an unregistered scope is refused. |
| `passkey-flow.mjs` | — (product) | the passkey round trip in a real browser: register one, sign out, sign in with it, then remove it again — a passkey that registers but cannot authenticate makes an account look protected when it is not. Needs Chrome; describe the virtual-authenticator lifetime in the section above. |
| `webhook-delivery.sh` | — (product) | a webhook is *created* is not a webhook *delivers*: a listener in the server's namespace, a real event, an HMAC check against the webhook's own secret, and the delivery record. |
| `client-id-metadata-live.sh` | — (product) | the positive path no e2e can reach: an https metadata document published in the console's web root, used as a `client_id`, materialized with its scopes, and continued into an authorize. |
| `backups.sh` | — (ops) | the backup timer is armed, enabled, and its newest run is recent, with a non-empty dump per database the manifest names. |
| `discovery-cors.sh` | — (product) | the discovery document, its advertised `jwks_uri` (not a guessed path — the two disagreed once), and both halves of the per-application CORS rule: an unregistered origin is refused, a registered one is allowed. |
| `exposure.sh` | — (security) | what the public edge must **not** answer: the `/internal/mail` outbox reader, anonymous `/v1` reads, and crash dumps on unknown paths. |
| `invitation-mail.sh` | — (product) | an invitation actually reaches the invited address, in the invitee's language. The console once claimed no mail was sent; this asks the only question that settles it |
| `consent-flow.mjs` | — (product) | the consent screen in a real browser: a third-party client asks for scopes, the person sees them, approving returns a code. Every other step of that flow is covered by `oauth-code-flow.sh`; this one exists because the screen itself is the thing being checked. Needs Chrome and a pre-registered third-party client (`CLIENT_ID=`). |
| `oauth-code-flow.sh` | — (product) | the authorization-code flow end to end: a public client it registers itself, PKCE authorization, sign-in, code exchange, userinfo, a refused code replay and a refused wrong verifier. This is the product's core promise in one run |
| `verify-deploy.sh` | — (product) | runs the three product probes below in sequence and prints one verdict. This is what "the deploy worked" should mean; a health check only says the process started |
| `password-reset.sh` | — (product) | forgot password end to end: request a code, read it out of the deployment's capture sink, set a new password, and prove the old one stopped signing in. Also records that an account in no organization cannot finish the flow, because the sign-in surface is org-scoped |
| `newcomer-onboarding.sh` | — (product) | a new account is created, joined to the org, signed in, refused with 403 because it holds no management role, and allowed once the role is granted. This is the admission gap written down as a test |
| `console-api-sweep.sh` | — (product) | signs in through the real BFF and calls every endpoint the console renders, including the org audit chain's own verify call. This is the check that catches "the console looks fine and loads nothing" |
| `edge-split.sh` | R11-06 | with the BFF upstream stopped, `/bff/*` returns 502 while `/t/…/authorize` still answers 302 — and the BFF path recovers on its own once an upstream exists |
| `workload-federation.sh` | R4-06 | an assertion from an issuer no trust row names is refused, and the server makes **zero outbound requests** for it — proven by a listener that records a self-check connection and nothing else |
| `resource-families.sh` | R5-03 | a key scoped to one resource family reaches that family (200) and is refused on another (403 whose detail **names** it), while a broad admin credential still reaches both |
| `invitation-join.sh` | R3-07 | an invited non-member signs in and is **auto-admitted** by the pending invitation naming their address; the membership exists afterwards and the invitation is marked accepted. A non-invited account cannot sign in at all (`account is not a member`) |
| `mtls-client-auth.sh` | R1-08 | a pinned certificate authenticates the client and the token carries `cnf.x5t#S256` equal to the pin; a different certificate and **no certificate** are both refused with `invalid_client` |

## What this directory does not contain

Several rows were verified before this directory existed, and their probes live only in the shell
history of the machine that ran them. Until they are ported here, treat those rows as
**verified once, not re-runnable**:

| requirement | what the lost probe did |
|---|---|---|
| R2-04 adaptive step-up | fresh browser → `mfa_required`; known device + seen IP → 200; `acr_values=2` still forced |
| R4-03 SP-signed AuthnRequests | the redirect-binding signature verified with `openssl` against the SP certificate |

Porting them is the highest-value next step for anyone continuing this work: an evidence claim that
cannot be re-run is a claim with a shelf life.

## Testing WebAuthn

A virtual authenticator is created through CDP and **lives only as long as that CDP session**. Two
consequences, both learned the hard way:

- `WebAuthn.addVirtualAuthenticator` + the click must happen in **one** connection. Adding it, closing
  the socket, and clicking in a later script leaves the ceremony waiting for a device that no longer
  exists ("正在等待你的设备").
- A passkey registered through a virtual authenticator is **dead** once the session ends: the private
  key was in that authenticator. Delete the credential row after the test, or the account keeps a
  passkey nobody can use.

```js
await send("WebAuthn.enable", { enableUI: false });
const { result } = await send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "usb", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
// ...click, then assert, all before closing the socket
```

## Counting the ledger

`bash scripts/ledger-count.sh` counts the requirement rows by the document's own rule and fails when
the header's number disagrees with them. The header is a claim written by hand; the rows are the fact.

## Seeing the UI, not just its bytes

`scripts/ui-tour.mjs` drives a real Chrome, signs in the way a person does, visits all twenty
console routes, and reports per page: did it render its heading, how many JS exceptions, which
requests came back >= 400. It also writes a screenshot per page.

```
chrome --headless=new --remote-debugging-port=9334 --user-data-dir=/tmp/profile about:blank &
CDP_PORT=9334 AUTH_UI_URL=https://auth.lincube.top VIEWPORT_WIDTHS=1440,768,390 node scripts/ui-tour.mjs
```

`VIEWPORT_WIDTHS` walks every page at each width; interactions run on the first one only. A single
width is not enough — at 390 and 1440 the console looked right while the tablet layout was scrolling
its action buttons off screen.

With `AUTH_UI_URL` set it also checks the sign-in page before signing in and the account centre
after — the second bundle shares one component package with the console, and leaving it untoured is
how it once ran a stale one.

Grepping a bundle proves the strings shipped. This proves the pages work.

## A note on what these probes are written to catch

Most of them fail a *fake* implementation, not a broken one. The pattern that recurs:

- a system that always says yes passes every "allows" test;
- a system that never ran the work passes every "did not disturb" measurement;
- a system that never connected passes every "did not connect" assertion.

So the interesting probes here are the controls: revoking a grant and expecting the edge to vanish,
deleting a policy and expecting a denial, recording a self-check connection before asserting no
connection was made, and comparing against a baseline before claiming a load had no effect.
