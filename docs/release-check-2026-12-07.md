# Release check — 2026-12-07

Second snapshot, re-run at the end of the day. The first (`release-check-2026-12-06.md`) recorded
seven suites; there are **fourteen** now — webhook delivery, resource scopes, message templates and
account merge were added and verified against the deployment, and the server image has moved half a
dozen times. Everything below was re-run against the image `724409a3…`.

## What is deployed

| piece | version |
|---|---|
| server | `ghcr.io/lincube-org/monaca-server:f4dae84e…` |
| gateway | `ghcr.io/lincube-org/monaca-gateway:8d9360f9…` |
| console | `assets/index-DMLOC9-S.js` |
| sign-in | `assets/index-DxO65KTJ.js` |

## Continuous integration

| workflow | run | result |
|---|---|---|
| `rust.yml` | 47680486476 | **success** — eight jobs (fmt+clippy, nextest, codegen, linux+windows, wasm differential, e2e, bench) |
| `web.yml` | 47681725633 | **success** — typecheck, unit tests, build, i18n coverage, stray-tag guard, **doc-number guard**, **route-coverage guard**, UI tour at three widths |

The first `web.yml` attempt failed, and that is worth recording: **the doc-number guard caught the
docs claiming "nine suites / 28 probes" when there were eleven and thirty-one.** The guard was added
two rounds earlier precisely because those numbers drift; this was its first real catch.

## Deployment verification — 133 checks, 14 suites

```
DEPLOY VERIFIED: 133 checks across 14 suites
```

| suite | checks |
|---|---|
| console sweep | 37 |
| newcomer onboarding | 9 |
| password reset | 10 |
| oauth code flow | 12 |
| invitation mail | 7 |
| exposure | 10 |
| discovery + CORS | 6 |
| backups | 6 |
| client id metadata | 4 |
| webhook delivery | 7 |
| resource scopes | 5 |
| message template | 5 |
| api key round trip | 8 |
| account merge | 7 |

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

## Browser paths checked by hand this cycle

| path | result |
|---|---|
| agent registration (key generated in the browser, uploaded, shown) | **7 checks**, and three bugs fixed on the way: a missing detail route, an owner select that never filled, an error message identical to the hint under it |
| passkey registration → sign out → passkey sign-in → removal | **7 checks**: `scripts/probes/passkey-flow.mjs` |
| SAML sign-in with a synthetic IdP | **3 checks**: `scripts/probes/saml-signin.sh` — and it still passes after the encrypted-assertion gate was added, which is the regression that mattered |
| webhook delivery and HMAC signature | **7 checks**, in the deploy verification |
| resource-scoped token: `aud` is the resource, unregistered scope refused | **5 checks**, in the deploy verification |

## What this snapshot does not cover

- **Load and HA**: single node, no Helm chart, no PITR (R11-03), no KMS (R11-04). `scripts/perf-baseline.mjs`
  records per-page times as a baseline, not as a pass/fail.
- **Restore**: a drill was run on 2026-12-06 (`docs/restore-drill-2026-12-06.md`) and passed; it was not
  re-run for this snapshot.
- **The twelve open requirements**: each is a decision or an infrastructure target —
  `docs/open-decisions.md` lists them as questions with a recommendation.
