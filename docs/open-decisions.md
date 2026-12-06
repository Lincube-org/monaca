# Open decisions

Twelve requirement rows are still open (`docs/requirements.md`: 65/77). None of them is blocked by
code I can write alone — each needs either a decision from you or an infrastructure target I do not
control. This page is the shortest path through them: one line each, my recommendation, and what
starts immediately once you answer.

## A. Decisions only you can make

| # | question | my recommendation | what happens when you answer |
|---|---|---|---|
| **R4-04** | Do we accept ADR 0013's reduction — decryption happens inside `risaml`, so the "re-scan the decrypted bytes" defence is not available — and turn encrypted-assertion acceptance on? | **Accept, and turn it on.** The reduction is documented and the alternative is no support at all. Phase one already refuses every ambiguous shape, so the attack surface is one encrypted assertion with no plaintext sibling. | One flag flip plus the acceptance cases in the probe; ~1 round. |
| **R5-01** | Cedar: is the M1 policy engine in scope, and if so is it **grant-only** (can widen what M0 allowed) or **deny-capable** (can also veto)? | **Grant-only first.** The engine already fails closed; letting an org policy veto is a second, larger design (and a way to lock yourself out). | The `policies` table gets a reader, an edit endpoint and evaluation at one decision point; ~3–4 rounds. Needs the answer before I start, because the two designs differ. |
| **R4-01 / R4-02** | SAML **IdP** mode (and IdP-initiated SSO) — the ledger says "not planned". Keep it that way? | **Keep it out.** The product is an SP today; becoming an IdP is a different product with its own security review. | Nothing — I would close both rows as "won't do" so the count stops implying they are pending. |
| **R4-05** | CAS: only worth it for university/government customers. Do we have any? | **Not now.** No target customer, no protocol. | If yes: ~3 rounds for server+validator and a probe. |
| **R6-07** | Biscuit offline-attenuation credentials: do we have an offline use case? | **Not now.** Tokens are short-lived and delegated online; Biscuit adds a revocation story we would then have to solve. | If yes: design first, not code. |
| **R1-09** | OpenID Foundation conformance: it costs money and an external run. Do we want the certificate? | **Later, but schedule it.** It is the one thing on this list a procurement team will ask for by name. | I can prepare the OP config and the evidence pack; the run itself is theirs. |

## B. Blocked on infrastructure you control

| # | what it needs | my recommendation | what I can do meanwhile |
|---|---|---|---|
| **R11-03** | WAL archiving / PITR: an object-store or NFS target for the archive | **Do it before any real customer data.** Today the RPO is the hourly backup; a disk failure loses up to an hour. | I can write the `archive_command` config and a restore-to-timestamp drill that runs the day you give me a target. |
| **R11-04** | KMS/Vault: which provider, and an endpoint the server can reach | **Whatever your cloud already runs** (AWS KMS, GCP KMS, or a Vault you operate). | The `KeyProvider` trait is the seam; I can write the adapter against a documented API without an account, but it cannot be tested until there is one. |
| **R12-01** | Helm chart: which cluster shape (ingress controller, storage class, cert manager) | **Do it when a second environment exists.** A chart written against one cluster is a chart nobody can install. | Nothing useful — a chart without a target is guesswork. |
| **R12-02** | Cross-cluster tenant migration: two clusters | Same as above. | The `clusters` table and a migration CLI stub, if you want the shape sketched. |
| **R12-03** | Mailer: a separate process or a warm connection set, so 400 connector tenants do not disturb the request path | **Measure first.** I have no evidence the current per-tenant pool actually disturbs anything at the load this deployment sees. | A load probe: N tenants × delivery, while timing the request path. If it does not bend, this row is a non-problem. |

## What I am doing without an answer

The open rows are the only part of the product that needs you. Everything else — verification,
documentation, the console, the sign-in experience, the operations runbook — continues, and the
release snapshot (`docs/release-check-2026-12-06.md`) is regenerated when it changes.
