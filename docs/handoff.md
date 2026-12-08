# Handoff

Written for whoever picks this up next. Every number below is produced by a command, not by memory.

## Where the ledger stands

```bash
bash scripts/ledger-count.sh      # rows: 65/77   header: 65/77
ls scripts/probes/*.{sh,mjs} | wc -l   # 52 probes
```

**No row is marked partially implemented.** A row says 「已实现」 only when there is a machine-verifiable
probe for it, or when the row's own acceptance is a document rather than a behaviour. The twelve open
rows are each a decision or an infrastructure target, not missing code: `docs/open-decisions.md`
lists them as questions with a recommendation.

## What the probes are

`scripts/probes/README.md` is the index. Most are shell probes that bootstrap a demo tenant against
the running deployment and print PASS/FAIL lines. Two are browser probes (`ui-tour.mjs`,
`consent-flow.mjs`, `signout.mjs`) because the thing being checked only exists in a browser.

`bash scripts/probes/verify-deploy.sh` runs the thirty suites and prints one verdict with a total it
counts itself — never quote a number that the script can print for you.

The probes are written to fail a *fake* implementation, not a broken one:

- a system that always answers yes passes every "allows" test;
- a system that never ran the work passes every "did not disturb" measurement;
- a system that never connected passes every "did not connect" assertion;
- **a check that cannot fail passes everything.** Four such checks were found and deleted or fixed
  here: an overflow test that compared a value to itself, a guard using a command the runner did not
  have, an e2e step that skipped when its file was missing, and a "PASS" line that inspected nothing.

## What is still not re-runnable

Two rows were verified before the probe directory existed, so their evidence cannot be reproduced by
running anything: **R4-03** (SP-signed AuthnRequests, checked once with `openssl`) and **R2-04**
(adaptive step-up). `scripts/probes/README.md` says what each one did.

For R2-04 the blocker is recorded in `docs/roadmap.md`: every TOTP code is rejected in that
environment, with seven things ruled out and their evidence. Do not re-derive them.

## Continuous integration

Both workflows are green on `feat/m2-o2-dcr` as of `240571e`; the snapshot with run ids is
`docs/release-check-2026-12-06.md`. Four gates, and each one proves something the others cannot:

| gate | proves | how to see it ran |
|---|---|---|
| typecheck + unit tests | it compiles and the units agree | the test count line |
| i18n coverage | every key has a Chinese string in both apps | `console zh-CN: N/N keys (100.0%)` |
| stray-tag guard | no `</Tag>xx>` fragment renders as text | `no stray fragments` |
| UI tour, 3 widths | 20 pages render, respond, and are labelled | `--- 1440px ---`, `--- 768px ---`, `--- 390px ---`, `ALL PAGES CLEAN` |

**A green run is not evidence that a gate executed.** Every one of these prints a line; read it.

## Claims whose evidence was a script that no longer exists

Five ledger rows record a result from a throw-away script that ran once on the HK box and was never
committed. The results were real — the rows describe what the script did and what it answered — but
**none of them can be re-run today**, and a check that cannot be re-run is a memory, not evidence.

| row | behaviour | durable evidence today |
|---|---|---|
| R1-07 | a signed request object (RFC 9101) is verified before its parameters are honoured | **`request-object.sh`** (5 checks) — the unsigned object names an unregistered redirect URI and is never sent there |
| R1-08 | mTLS client authentication with a pinned certificate fingerprint, and `cnf.x5t#S256` in the token | **`mtls-client.sh`** (7 checks) |
| R3-01 | SCIM Groups round trip (members, unbound-key refusal) | **`scim-groups.sh`** (8 checks) — which found that `GET /Groups/{id}` answered 405, now fixed |
| R5-03 | an admin credential narrowed to one resource family (`monaca:admin:clients`) | **`admin-families.sh`** (11 checks) — three ceilings, each reaching its own family and refused the other |
| R11-05 | `/internal/*` certificate-fingerprint pinning | **`internal-mtls.sh`** (5 checks) plus five unit tests on the decision itself |

**All five were converted on 2026-12-07.** Each row above now names a probe that runs in every sweep,
and the conversion was not clerical: it found that `GET /Groups/{id}` answered 405, that a JWKS was
ignored when it was sent on create, and that a group member without an email makes an export
impossible to re-import. Claims that are re-run keep finding things; claims that are remembered do
not.
## Known limitations, found by using the product

**A provisioning key is bounded by its own scopes now.** SCIM used to demand the full management tier
and then ignore what the key's scopes said, so a key minted for one family still reached provisioning —
the credential an identity provider keeps, long-lived and in another vendor's configuration.
`ManagementFamily::Scim` puts it under the same rule as clients and orgs; `scim.sh` mints a
clients-only key and asserts SCIM answers 403.

**mTLS client authentication is inert until a terminator is configured — and that is the fix.**
RFC 8705's fingerprint arrives as `x-client-cert-sha256` because the TLS handshake happens in front
of this process. A header is worth exactly what its writer is worth, so two changes landed together:
the gateway deletes that header from anything a browser sends, and the server drops it unless the
socket peer is inside `MONACA_TRUSTED_PROXY_CIDRS`. With the list empty — the default — nothing is
trusted, so a forged fingerprint authenticates nobody. A deployment that really terminates mTLS sets
the list to its proxy and lets that proxy inject the header.

**The browser probes now set up their own preconditions.** `session-idle.mjs` used to assume the
tenant already had a short idle timeout, so on a fresh deployment it failed for a reason that was not
a defect — and then it found the setting on the wrong endpoint (`/v1/sign-in-experience`, not
`/v1/tenant`, which is the lifecycle route). It now reads the current value through the BFF, sets it
for the run, asserts the session ends, and restores it.

**Consent is a block on the sign-in page, not a separate screen.** A third-party authorization shows
"将授予以下权限 openid profile" above the password field: the person sees what is being granted while
signing in, and signing in *is* the approval. Consent is then remembered per client and account, so a
second authorization is silent. Both facts are asserted by `consent-flow.mjs`; the probe looked for a
separate post-login screen for a while and could never find one, which is what a probe looks like when
its model of the flow is wrong rather than the flow.

**A machine identity is paused, never deleted — and that pause only just became reachable.**
`PATCH /v1/orgs/{org}/agents/{agent}` takes `{"state": "active"|"disabled"}`. Until it existed, an
agent was permanent: the column was there, the grant path already refused a non-`active` agent
(`agent_grants.rs`), and nothing could ever write it. There is still no `DELETE`, deliberately — an
agent owns keys, grants and audit history, and removing the row would orphan all three.

**Bulk account import and export are Full-access operations too, so the console has neither.**
`POST /v1/accounts/import`, `GET /v1/accounts/export` and the job reader all call
`authorize_admin_full`, while a browser session carries write. A card was built for them, tried
against the deployment, answered `Insufficient scope`, and was reverted in the same round: a batch
that writes thousands of rows at once is exactly the kind of operation that should need more than a
click. The capability is real — `bulk-import.sh` proves it — it just is not reachable from here.

**The console cannot mint machine credentials, by design.** `POST /v1/api-keys` requires *full*
management access; a browser session carries *write*. That is the guard that stops a partially
privileged session from creating a key whose scope ceiling exceeds its own, so the console lists the
keys (scopes, ceiling, last use) and says who can change them, rather than offering buttons that
answer 403. Creating one is a job for a credential that already has full access.

A related piece of housekeeping: `DELETE /v1/api-keys/{id}` **revokes** rather than removes, so every
probe run leaves a row behind. The demo tenant had accumulated 22 of them; they are gone now, and a
future probe should reuse one fixed name and expect the list to grow rather than assuming a delete.

0. **The domains *page* this file used to describe as missing was never missing.** The console had a
   complete custom-domain section inside **Settings** all along — list, TXT challenge, verify,
   revoke. A standalone page was written for it, built, deployed, and then thrown away when the
   section was found by scrolling. The lesson is in the shape of the mistake: a feature can be absent
   from the navigation and present in a page, so search the message keys (`tenant.domains.*`) before
   concluding it has no UI.

Three things the console cannot do today. None is a bug in the sense of "the code is wrong"; all
three are gaps a next owner should know about before promising them to a customer.

1. **The organization switcher can only ever show the default organization.** The console renders a
   switcher, but `lookupOwnOrgs` in `apps/gateway/src/bff.ts` looks the account up in *one* org's
   member list (`bffDefaultOrg`) — there is no "my organizations" endpoint in §6.2, so a person who
   belongs to three orgs sees one. Adding `GET /v1/my/orgs` and pointing the BFF at it is the fix;
   it is a new API surface, so it was not improvised.
2. **Agents cannot be deleted**, only their keys revoked (`DELETE /v1/agents/{agent}` does not exist).
   That may be deliberate — an agent is an audit subject — but it means a typo in a name is permanent.
3. **Organizations cannot be deleted**, only archived (`DELETE` answers 405, `PATCH {state:"archived"}`
   works). Archiving keeps the org in the admin list with `state: archived`.

## Five things this stage learned the hard way

1. **Confirm the entry point exists before testing its behaviour.** One row cost seven rounds for an
   endpoint that was not the main path; another for a URL that was not in the router at all.
2. **Every "did not happen" assertion needs a positive control.** A listener that never started and a
   system that never connected produce identical evidence.
3. **A number in prose drifts.** The ledger header said 63 while the rows said 64; the deploy
   verification was quoted at 45, 56, 63, 67 and 70 as it grew. Both are now printed by a script.
4. **A shared component ships in as many bundles as there are apps.** Fixing `packages/ui` and
   rebuilding only the console left the sign-in page running the old code — twice, once behind a
   stale Vite dependency cache.
5. **Check the page you think you are checking.** A probe that asserted "the sign-in page" ran after
   sign-in and was looking at the console; a status code that looked like a pass was an error
   redirect. Read the location, not the code.
