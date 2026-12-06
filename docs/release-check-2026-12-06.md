# Release check — 2026-12-06

A snapshot of everything that was run against commit `240571e`, so that "it works" is a set of
reproducible facts rather than a memory.

## What is deployed

| piece | version |
|---|---|
| server | `ghcr.io/lincube-org/monaca-server:39c0d12d8f50e725ea594a7bac560008d2ca7595` |
| gateway | `ghcr.io/lincube-org/monaca-gateway:8d9360f9e02a13ffeab5e3ef5c9ae750beb2c428` |
| console | `assets/index-M1jLgI-M.js` |
| sign-in | `assets/index-DxO65KTJ.js` |
| postgres | `monaca-dev-postgres-1`, up 9 days, healthy |

## Continuous integration

| workflow | run | result |
|---|---|---|
| `rust.yml` | 47661365740 | **success** — fmt+clippy, nextest, codegen, linux+windows builds, wasm differential, e2e (server smoke + acceptance), bench |
| `web.yml` | 47661370651 | **success** — typecheck, unit tests, build, i18n coverage (1240/1240 console, 321/321 sign-in), stray-tag guard, UI tour at three widths, screenshots artifact |

## Deployment verification — 91 checks, 7 suites

```
DEPLOY VERIFIED: 91 checks across 7 suites
```

| suite | checks | what it proves |
|---|---|---|
| console sweep | 37 | every endpoint the console renders answers for a signed-in operator; both audit chains verify; the session cookie is HttpOnly and Secure |
| newcomer onboarding | 9 | an account can be created, admitted, and is refused until a role is granted |
| password reset | 10 | the code is read out of the delivered mail and changes the password |
| oauth code flow | 12 | PKCE is mandatory, an unregistered redirect is refused, a code buys one token and only with the right verifier |
| invitation mail | 7 | an invitation reaches the address it names, in the invitee's language |
| exposure | 10 | the outbox reader is not proxied, anonymous API reads are 401, security headers are present, no crash dumps |
| discovery + CORS | 6 | the advertised `jwks_uri` serves keys; a registered origin is allowed and an unregistered one is not |

## UI — 20 console pages × 3 widths, plus the sign-in app

```
--- 1440px ---
--- 768px ---
--- 390px ---
404 route            has a title              err=0 way-back ok
auth sign-in          登录以继续                   err=0
auth account         账号安全                     err=0 http=
ALL PAGES CLEAN
```

Asserted per page: a heading rendered, no JS exception, no response ≥ 400, every control has an
accessible name, no horizontal overflow, no stray markup. Interactions: layout switch, dialog open and
Escape, audit payload disclosure, tenant-chain verify, chain export, account-centre link, 404 page.

## What this snapshot does not cover

- **Load**: one developer's deployment, single node, no HA. `scripts/perf-baseline.mjs` records
  per-page times as a baseline, not as a pass/fail.
- **Restore**: backups exist (`backups/`), and `deploy/restore-drill.sh` is the drill, but a restore
  was not run for this snapshot.
- **The remaining requirements**: 64 of 77 rows in `docs/requirements.md` are done; the open ones are
  infrastructure (Helm/KMS/PITR), explicitly unplanned (SAML IdP mode), or waiting on a decision
  (SAML encrypted assertions, ADR 0013).
