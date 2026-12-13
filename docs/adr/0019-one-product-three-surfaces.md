# ADR 0019 — One product, three surfaces

Status: **accepted** (2026-12-13)

## What exists, and where it stops

The platform is an account system, not only a protocol engine. An application that must build its
own admin UI has not outsourced its account system; it has outsourced authentication and kept the
account lifecycle. The three delivery surfaces are therefore one product:

- the core (`crates/monaca-server`, the `/t` and `/v1` HTTP surfaces, PostgreSQL);
- the hosted account centre (`apps/auth-ui`, `/sign-in` and `/account/:tenant`);
- the admin console (`apps/console`, its own OIDC client behind the gateway BFF).

The SDK packages (`@monaca/sdk`, `@monaca/node`, `@monaca/vue`) are clients of the HTTP contract.
They are a distribution surface, not a fourth account implementation.

Today nothing enforces that shape. A package could import an app and still pass CI, and the
deployed gateway image contains neither SPA, so the suite is only complete under `bun run dev`.

## Decision

1. **One product, one version, one contract.** Surfaces may deploy independently; the product does
   not split into separately versioned account systems. A change to the contract lands with its
   Rust producer, generated SDK types, and both frontends in one commit.
2. **The account centre is hosted.** It is `apps/auth-ui`, sharing the app with sign-in. No
   embeddable account-centre component is promised: embedding would put session, cookie and
   version compatibility into every consumer.
3. **The console ships with the product but is optional to serve.** It is a separate OIDC client
   with neutral chrome. An operator may leave it unserved by unsetting its static root; the
   management API remains the surface for automation.
4. **Dependency direction is `apps/* -> packages/*`.** No `packages/*` or `modules/*` may depend
   on an app. `@monaca/sdk` depends on the OpenAPI contract only; `@monaca/ui` never depends on the
   SDKs; `@monaca/node` and `@monaca/vue` never depend on the design system. This is enforced by
   `scripts/check-boundaries.ts` in CI.
5. **One public origin serves the suite.** When `MONACA_CONSOLE_ROOT` and `MONACA_AUTH_UI_ROOT` are
   set, the gateway serves the console at `/` and the hosted account centre at `/auth/`. Unset
   roots preserve the dev and external-hosting modes; the protocol endpoints never move.

## Consequences

- The console is not a separate product with its own contract. It consumes `/v1` through the BFF
  and is allowed to change in the same commit as the server.
- SDK consumers never pull Vue or a design system as a transitive dependency.
- Deployments get the complete suite from the gateway image; a separate-origin UI deployment stays
  possible but must override the two URLs.
- Embedding the account centre inside a customer application is explicitly out of scope. A future
  ADR would have to explain how it owns or proxies the session cookie before that changes.
