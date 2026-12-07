# Release check — 2026-12-08

The fourth snapshot, and the first one taken after the console stopped being the only thing that
changed. It replaces `release-check-2026-12-07-b.md` as the current picture.

## What is deployed

| piece | version |
|---|---|
| server | `ghcr.io/lincube-org/monaca-server:54dc5397…` |
| gateway | `ghcr.io/lincube-org/monaca-gateway:8d9360f9…` |
| console | built from `feat/m2-o2-dcr`, served at `logto.lincube.top` |

## Continuous integration

| workflow | result |
|---|---|
| `rust.yml` (fmt + clippy, linux/windows builds, nextest, codegen, e2e, wasm, bench) | **success** |
| `web.yml` (typecheck, i18n coverage, guards, mocked UI tour) | **success** |

One `e2e` run failed with `Failed to start server. Is port 38400 in use?` and passed on re-run. That
is a port flake in the walk-through harness, not a product failure, and it is recorded here rather
than quietly retried until it looked green.

## Deployment verification — 259 checks, 30 suites

```
DEPLOY VERIFIED: 259 checks across 30 suites
```

Every suite is a script in `scripts/probes/`; the count is asserted by `scripts/check-doc-numbers.sh`
so this document cannot drift from the runner.

## Browser verification — five probes, all green

| probe | what it proves |
|---|---|
| `ui-tour.mjs` | 20 pages × 3 widths render without exceptions or sideways scroll; six dialogs open with the field that makes them usable |
| `signout.mjs` | signing out visits the provider's end-session endpoint and the next visit asks for a password |
| `consent-flow.mjs` | the consent block lists the scopes before the password field, and signing in returns a code |
| `session-idle.mjs` | an idle timeout ends the session — set for the run through the BFF and restored afterwards |
| `passkey-flow.mjs` | a passkey registers with a virtual authenticator and signs in |

## Product changes in this stage

| area | before | now |
|---|---|---|
| SCIM `GET /Groups/{id}` | **405** — a connector could never read a group back | implemented |
| SCIM `PATCH /Groups/{id}` | absent — membership changes impossible | `add`/`remove`/`replace` on members |
| workload trust | create-only | `DELETE` with an audit event |
| agent lifecycle | create-only; `state` was never written | `PATCH {state}` and a control on the row |
| API keys | revoked rows accumulated for ever | `POST …/purge` for already-revoked keys, audited |
| encrypted SAML assertions | refused | accepted; 10-check suite including the wrong-key refusal |
| custom fields, workload identity, SAML SP key, signing keys, LDAP directories | no console surface | each has a card, each asserted by the tour |

## Claims that stopped being memories

Five ledger rows used to cite a throw-away script that no longer exists. All five now name a probe
that runs in the sweep: `request-object.sh`, `mtls-client.sh`, `scim-groups.sh`,
`admin-families.sh`, `internal-mtls.sh` (the last one with unit tests on the decision itself).

## Operations

- **Restore drill (2026-12-08):** the 00:04 snapshot restored in **848 ms** (control, 7/7 tables) and
  **1422 ms** (tenant, 87/87 tables); the restored audit chain had 2749 events with
  `max(seq) = count`, i.e. no gap. The scratch databases were dropped.
- **Backups** run hourly on a systemd timer with 14-day retention; the dumps are still on the same
  host, which is the one failure they cannot survive.
- **Performance baseline** (`docs/performance-baseline.md`): the server answers discovery in
  ~0.25 ms; a user sees 60–80 ms through the tunnel; the token endpoint's ~60 ms is one Argon2
  client-secret verification by design.

## What this snapshot does not cover

- **Load beyond 20 concurrent requests.** Measured once, documented, not re-run since.
- **Off-host backup.** Still needs a destination.
- **The eleven open requirement rows** — `docs/open-decisions.md`, each a decision or an
  infrastructure target.
