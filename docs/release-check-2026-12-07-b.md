# Release check — 2026-12-07, third pass

Re-run at the end of the console stage. The first snapshot recorded seven suites; the second eleven;
this one **twenty-eight suites and 239 checks**, plus five new console surfaces that did not exist
when either was written.

## What is deployed

| piece | version |
|---|---|
| server | `ghcr.io/lincube-org/monaca-server:e8c9fbd0…` |
| gateway | `ghcr.io/lincube-org/monaca-gateway:8d9360f9…` |
| console | `assets/index-k4Vh1sQz.js` (built at `74ceeb7`) |

## Continuous integration

| workflow | run | result |
|---|---|---|
| `rust.yml` | 47727481914 | **success** |
| `web.yml` | 47746994873 | **success** |

Both guards did their job this stage: the doc-number check caught "twenty-one suites" being counted as
"one suite" (a false positive in the guard, fixed), and it caught the docs lagging the suite count
twice.

## Deployment verification — 200 checks, 23 suites

```
DEPLOY VERIFIED: 239 checks across 28 suites
```

New since the second snapshot: `sso oidc` (8), `ldap sign-in` (8), `scim` (8), `custom domain`
(11), `sync hooks` (8), `sign-in toggles` (5), `mfa policy` (5), `bulk import` (6), and
`account merge` (7), `sync hooks` (8), and `saml encrypted assertion` (10), and `hygiene` (8) — the last one checks that every suite before it
left the tenant as it found it — the last one being
R4-04's positive case, which no earlier snapshot could run. The custom-domain suite grew from 8 to 11
when deletion was added.

## UI — 20 pages × 3 widths, and the cards a person actually uses

```
ALL PAGES CLEAN
```

Beyond rendering, the tour now opens and checks the dialog behind every surface this stage added:

```
sync hooks: dialog offers the point selector
saml providers: dialog offers the metadata field
signing keys: rotate confirmation opens
custom domains: adding a hostname puts it in the list
ldap dialog: opened all 7 required fields
agent dialog: opened options=2
```

## What this stage added to the product

| surface | before | now |
|---|---|---|
| token signing keys | rotation was a curl command | a card that rotates, and shows the overlap window |
| SAML providers | the protocol worked end to end; the console could not configure it | a card that pastes IdP metadata and hands back the SP URLs |
| synchronous hooks | no surface at all | a card with the five decision points and the failure policy, plus an 8-check probe |
| LDAP directories | no console surface | a card, verified by signing in against a real slapd |
| custom domains | no delete route (only revoke) | `DELETE` implemented, and the probe uses it |
| machine credentials | no surface | a **read-only** card, because minting one needs full access |

## What this snapshot does not cover

- **Load and HA** — unchanged: one node, no Helm chart, no PITR (R11-03), no KMS (R11-04).
- **Restore** — drilled on 2026-12-06; not re-run for this snapshot.
- **R4-04's positive case** — the per-connector opt-in exists and is proven to change behaviour, but an
  encrypted assertion that survives canonicalisation has not been produced, so acceptance itself is
  still unverified.
- **The twelve open requirement rows** — `docs/open-decisions.md`, each a decision or an
  infrastructure target rather than missing code.
