# Post-M0 hardening roadmap

This document sequences the work after the M0 feature build. The batches are ordered by what
breaks first in a real deployment, not by what is easiest to write.

Each capability in every batch closes the same way: contract update + migration (when storage
changes) + a positive e2e step + a negative e2e step that fails when the capability is bypassed.
A configuration switch alone is not acceptance.

## Batch A — Functional and security correctness

These are defects in behavior that M0 already promises. They come first because a production
deployment cannot compensate for them with operational tooling.

1. **Revocation propagation.** `/t/{tenant}/oauth2/revoke` records an access token's `jti` in
   `tenant.revoked_access_tokens`, and `userinfo` consults it, but the `/v1` management verifier
   does not. A revoked admin or automation token still opens the management API. The fix is a
   revocation check in `management::authorize_admin`; the negative e2e mints two tokens, revokes
   one, and proves the revoked token is `401` while the other still works.
2. **Rate limiting.** No layer currently bounds request volume. Add a configurable gate with a
   tenant-wide layer and a per-client layer for the `authorize`, `token`, `userinfo` and
   management endpoint classes. Config lives in the tenant schema (`rate_limits`), is managed
   through `/v1/rate-limits`, and is enforced in-process with a bounded bucket cache. A rejected
   request is `429 MONACA_TOO_MANY_ATTEMPTS` with `Retry-After`. Defaults are deliberately
   generous so an existing deployment is not throttled on upgrade.
3. **Interaction state persistence.** `interactions`, pending TOTP enrollments and WebAuthn
   challenges live in process memory (`AppState`). A restart loses in-flight sign-ins, and a
   second instance cannot complete a flow that started on the first. Move all three to the tenant
   schema (`interactions`, `totp_enrollments`, `passkey_challenges`), seal the pending TOTP seed
   with the tenant DEK, and make every transition a transactional row update. The e2e proves a
   flow that starts on one server process and finishes on a freshly started one; replay after
   restart must still be `409`, and an unknown interaction `404`.
4. **Bounded caches.** After (3) the remaining process maps are the signing-key cache and the
   rate-limit buckets. Both get an explicit capacity with eviction, so a long-lived process cannot
   grow without a bound.

Why first: (1) is a security bypass, (2) is availability, (3) breaks single-instance restarts and
blocks horizontal scaling. All three change protocol/management contracts, so doing them before B
keeps the contract surface stable while metrics and roles are layered on.

## Batch B — Operability and contracts

1. **Structured logs and metrics.** Request count, latency (P50/P95/P99), error rate, and the
   answer to "which client/tenant/endpoint is slow", covering the new rate-limit rejections and
   revocation failures. Structured JSON logs and Prometheus `/metrics` are implemented; OTLP
   export from `MONACA_OTLP_ENDPOINT` is deferred (`R11-02`).
2. **Least-privilege `monaca_app` role.** Tenant pools currently reuse the control database DSN
   (a superuser) for request-path work. The runtime login must be `monaca_app`, granted only the
   org roles it needs; provisioning and migrations keep the admin DSN.
3. **OpenAPI completeness.** `ApiDoc` only registers `/healthz` and `/version`, and
   `packages/sdk` is `export {}`. Register the protocol/management surface and generate the SDK
   from it, with the drift check enforcing both.

Why second: metrics should observe the gates added in A rather than be rewritten around them, and
the DB role change touches provisioning, pools and migrations — after A, those paths have
regression coverage. OpenAPI is a contract artifact; it is cheaper once the A endpoints are final.

## Batch C — Performance

1. **A repeatable benchmark first.** `bun run bench --profile smoke|full` builds a fresh fixture
   through the same CLI/API the acceptance walk-through uses, then measures P50/P95/P99, throughput
   and error rate for `authorize`, `token`, `userinfo`, `management`, the revoked-token `/v1` path
   and the full interactive flow. It also records queries per request (`pg_stat_statements`), a
   rate-limit concurrency ramp, tenant-pool cold/warm behavior at 50/198 tenants, and a
   control-pool vs `monaca_app` comparison. The script is in `scripts/bench/`, the fixture and
   PostgreSQL parameters are fixed per profile, and the CI `bench (smoke)` job runs it on a clean
   Linux runner with a disposable `postgres:18` that preloads `pg_stat_statements`.
2. **Baseline first, optimize only what it names.** The full profile was run on a Windows
   workstation (`docs/bench/results/full-windows-2026-11-04.json`, 200 tenants / 200 created
   accounts / 20 created clients / 1000 iterations; demo also holds the bootstrap admin account
   and the two seeded clients) and the smoke profile on CI
   (`docs/bench/results/smoke-ci-41820073251.json`, 10 tenants / 100 iterations). The 198 extra
   tenant databases are deliberately empty: they exist for the pool section, not for per-tenant
   account volume. Both runs use one server instance, `fsync=off`, `synchronous_commit=off` and
   `max_connections=500`; the numbers are comparative, not a production SLO.

### Results

Full profile, concurrency 1, Windows workstation:

| path | P50 ms | P95 ms | P99 ms | rps | DB queries/request |
|---|---:|---:|---:|---:|---:|
| `authorize` | 4.94 | 8.41 | 16.29 | 169 | 7.0 |
| `token` (`client_credentials`) | 42.31 | 53.18 | 66.84 | 23 | 4.0 |
| `userinfo` | 2.62 | 4.77 | 5.39 | 345 | 5.0 |
| `management` (`GET /v1/accounts?limit=1`) | 3.73 | 6.46 | 15.84 | 232 | 7.0 |
| `management-revoked` | 2.00 | 4.38 | 5.47 | 431 | 3.0 |
| `flow` (authorize → sign-in → code exchange) | 101.03 | 132.65 | 182.69 | 10 | 50.0 |

The Linux CI smoke run is faster in absolute terms (`token` P50 19.1 ms, `management` P50 2.4 ms)
but the query counts are identical.

**Where the queries go** (each path, per request):

* `management` 7: control tenant row, signing keys, client, the caller's roles, revocation lookup,
  rate-limit upsert, and the endpoint's own account read.
* `userinfo` 5: control tenant row, signing keys, revocation lookup, rate-limit upsert, account.
* `token` 4: control tenant row, client, org lookup, rate-limit upsert. The 42 ms is dominated by
  Argon2 verification of the client secret, not by the database.
* `authorize` 7: control tenant row, client, org, redirect URI, interaction INSERT, expired
  interaction DELETE, rate-limit upsert.
* `management-revoked` 3: control tenant row, signing keys, revocation lookup — the revocation
  check returns before the rate gate and the endpoint query.
* `flow` 50: the interactive path dominates. It includes five `interactions` statements, session
  and auth-code writes, org/member/role reads, and the audit-chain head/insert/update in an org
  transaction. The 101 ms is two Argon2 verifications (password and client secret) plus those
  writes.

**Rate-limit hot row** (one tenant counter row, `GET /v1/accounts?limit=1`, 1000 requests per
level):

| concurrency | P50 ms | P99 ms | rps |
|---:|---:|---:|---:|
| 1 | 3.50 | 9.26 | 250 |
| 4 | 3.64 | 7.58 | 974 |
| 16 | 12.86 | 58.53 | 1128 |
| 64 | 46.22 | 69.98 | 1350 |

The knee is at 16 concurrent requests: throughput continues to rise to 64, but P50 grows 13× and
P99 9×. The configured tenant defaults are 600/min (10 rps) and 1200/min for `userinfo`, so normal
traffic is below the knee. The rejection path is cheaper than an accepted request (it returns after
the counter check), which is the desired behavior under abuse.

**Tenant pool** (one public `sign-in-experience` request per tenant, cold then warm):

| tenants | phase s | cold P50/P99 ms | warm P50/P99 ms | warm hit rate | connections | cold / warm connect avg |
|---:|---:|---:|---:|---:|---:|---:|
| 50 | 11.35 | 182.9 / 426.9 | 5.46 / 143.1 | 100% | 102 | 145.1 / 0.0 ms |
| 198 | 138.22 | 344.6 / 678.1 | 414.1 / 682.2 | 32.5% | 127 | 131.0 / 118.9 ms |

The 50-tenant case fits the default cache cap (`MONACA_TENANT_POOL_CACHE=64`) and warms to 5.5 ms
P50. The 198-tenant case does not: the mailer polls every active tenant every 5 s
(`active_tenants` plus one `email_connector` query per tenant), so the 64-entry cache is swept
continuously; the warm pass sees a 32.5% hit rate, 118.9 ms average pool creation, and 414 ms P50.
The phase is also long enough (138 s) that the mailer tick is part of the measurement. This is a
configuration/design issue, not a micro-optimization: either
`MONACA_TENANT_POOL_CACHE` must be at least the active tenant count with `max_connections` sized
for it, or the mailer's all-tenant sweep needs a control-plane connector index (or a negative-cache
TTL). Both change deployment or visibility semantics, so they are not in M0.

**`monaca_app` vs control pool** (mean of two control passes, 300 iterations per scenario):

| scenario | P50 control → app | P50 delta | rps control → app | rps delta |
|---|---:|---:|---:|---:|
| `management` | 3.19 → 2.96 ms | −7.4% | 281 → 257 | −8.6% |
| `authorize` | 2.65 → 2.39 ms | −9.7% | 317 → 359 | +13.3% |
| `token` | 38.18 → 42.06 ms | +10.2% | 26 → 23 | −11.7% |
| `userinfo` | 2.71 → 2.67 ms | −1.3% | 306 → 273 | −10.5% |

The app pool has no material P50 or throughput penalty; P99 differences swing by tens of
milliseconds because 300 samples are noisy. The opt-in role is not a performance reason to keep
the privileged login.

### Optimization decision

**No implementation changed in this batch.** Every candidate the baseline points at either changes
semantics or is outside M0:

* The request-path query count is dominated by freshness-critical lookups: the control tenant row,
  signing keys, client/account/roles, and the revocation row. Caching any of them changes how
  quickly a suspension, key rotation or revocation takes effect; the contract does not authorize
  that, so it is a separate decision, not a silent optimization.
* `token` and `flow` are expensive because of Argon2 client-secret and password verification.
  Weakening or caching that is a security-policy change; the absolute cost (23 rps at one process
  on Windows, 53 rps on the Linux runner) is acceptable for M0.
* `authorize` pays one `DELETE … WHERE expires_at <= now()` per request. Moving it to a periodic
  cleanup would save one of seven queries; not worth a new background task in M0.
* The 198-tenant pool degradation is the mailer sweep plus the 64-pool cap. Fixing it changes
  either the mailer's delivery latency or the connection budget; that is a design decision and is
  recorded above rather than coded here.

**Redis: not for M0.** The shared DB counter is correct and the measured knee (16 concurrent
requests) is above the configured 600/min (10 rps). Redis would add a second failure domain,
credentials, HA and a split-brain story to remove contention that only appears under a burst far
above the enforced limit. Revisit if sustained per-tenant concurrency becomes a product
requirement, or if a future limit is raised by orders of magnitude.

Why last: A and B change the query mix and request instrumentation, so a benchmark taken before
them measures the wrong program. No optimization lands without a before/after number, and no
semantic change lands without a contract decision.

## Batch D — Capacity from the baseline

The C baseline said the 198-tenant pool phase was the capacity risk. This batch only changes
mechanisms whose effect is invisible to a request: the mailer's work list, the pool cache's
eviction order, and the measured connection budget. It does not cache tenant/key/client/role/
revocation data, weaken Argon2, or rewrite the interaction flow.

### Scale curve, before → after

`bun run bench --profile scale --only-pool` on the same Windows fixture: 400 tenant databases, one
server instance, `max_connections=500`, `fsync=off`, 50/100/200/400 active tenants. Before is the
C-era binary; after is the mailer index plus LRU eviction. Full reports:
`docs/bench/results/scale-before-windows-2026-11-04.json`,
`docs/bench/results/scale-after-windows-2026-11-04.json`, and the comparison
`scale-compare-windows-2026-11-04.json`.

| tenants | phase s before → after | cold P50 before → after | hot P50 before → after | hot hit before → after | mixed hit before → after |
|---:|---:|---:|---:|---:|---:|
| 50 | 10.2 → 13.0 | 182 → 237 ms | 1.4 → 1.3 ms | 100% → 100% | n/a |
| 100 | 131.7 → 84.6 | 254 → 235 ms | 130 → 1.5 ms | 65% → 100% | 62.5% → 60% |
| 200 | 208.7 → 113.1 | 460 → 240 ms | 336 → 1.6 ms | 39.3% → 100% | 37.3% → 60% |
| 400 | 304.1 → 171.0 | 459 → 252 ms | 257 → 1.5 ms | 29.2% → 100% | 30.3% → 60% |

Mailer work per phase:

| tenants | connector queries before → after | index/active-list queries | activation peak connections before → after | steady tenant connections |
|---:|---:|---:|---:|---:|
| 50 | 104 → 0 | 1/tick | 20 → 1 | 100 |
| 100 | 1,644 → 0 | 1/tick | 19 → 3 | 128 |
| 200 | 1,358 → 0 | 1/tick | 21 → 0 | 128 |
| 400 | 1,620 → 0 | 1/tick | 24 → 3 | 128 |

The mailer index removes every per-tenant connector query when the tenant has no connector. The
active list is now `tenants_with_email_connector` (one control query per 5 s tick, same as the old
`active_tenants`), not `active_tenants` plus N tenant-database opens. Hot P50 and hit rate improve
by an order of magnitude because the background sweep no longer evicts the 50-tenant working set.

Honest trade-offs:

* **Cold start at 50 tenants is slower** (182 → 237 ms P50) and the cold hit rate drops from 84.6%
  to 50%: the old mailer prewarmed pools as a side effect of scanning every tenant; the index stops
  that. Each request still does two pool lookups (the first creates, the second hits), hence 50%.
* **Mixed at 100 tenants is slower** (114 → 225 ms P50) for the same reason: the hot 50 plus a
  50-tenant churn working set exceed the 64-entry cache, so the churn evicts hot pools. At 200/400
  the mixed P50 improves (342/314 → 233/224 ms) because the old mailer churn was worse. The mixed
  hit rate plateaus at 60% — this is a capacity limit (working set > cache), not an eviction-order
  bug. A deployment whose hot set is 100 tenants needs a larger cache and more connections, not
  just LRU.
* `phase s` and `mailer_ticks` are not comparable across the two reports (the hot/mixed passes
  lengthen the phase); `connector_queries` and the per-pass latency/hit metrics are.

### Connection budget

Observed steady state after the fix: ~2 live tenant connections per cached pool, so 64 cached pools
hold ~128 tenant connections independent of the registered tenant count; the activation step itself
now creates 0–3 (the mailer no longer prewarms). The ceiling depends on both knobs:

    max_connections >= MONACA_TENANT_POOL_CACHE × MONACA_TENANT_POOL_SIZE + control/admin headroom

With the defaults (cache 64, pool size 5) the worst case is 320 + ~12 control/admin. A
`max_connections=100` server is already below the observed 128 at 100 active tenants, and the
C-era all-tenant mailer stalled a 198-tenant fixture at `max_connections=200`. The safe choices are:

* **Keep 5:** `max_connections >= 400` (the dev compose now sets 400).
* **Keep 100–200 connections:** `MONACA_TENANT_POOL_SIZE=2` and a cache of at most ~32–64
  (observed ~2 connections per pool; 64 × 2 + 12 = 140, so 200 is safe).
* **Large tenant counts:** size the cache to the hot working set, not to all tenants. Covering 400
  tenants at pool size 5 would require 2,000 connections.

### What changed

1. **Mailer work list.** Control migration `control_2.sql` adds `tenant_email_connectors`; connector
   writes maintain it and `migrate` reconciles pre-index connectors. The five-second cadence and
   delivery semantics are unchanged. The mailer queries only indexed tenants.
2. **Pool eviction.** The tenant-pool map now records a last-use tick and evicts the least recently
   used entry on a miss; the hit path only updates that entry. Hot hit rate reached 100% at every
   scale point; mixed hit rate improved at 200/400 (37/30 → 60%).
3. **Activation.** Activation of N tenants now creates 0–3 connections; the old 19–24 peak and the
   1,300–1,600 connector queries per phase are gone. No batching code was added because the
   connection slope from activation is flat; the cold sweep still creates one pool per first
   request, which is the real workload.

### Not done (semantic or infrastructure decisions)

* **Tenant row cache:** would delay tenant-state changes (suspension, reactivation, archiving) by
  the TTL; a multi-instance invalidation channel is needed for correctness. Not implemented.
* **Signing-key cache:** would delay a new key in JWKS and therefore token verification by the
  TTL; safe only if rotation is versioned or invalidated. Not implemented.
* **Client/role cache:** would delay secret rotation and permission removal; security-sensitive,
  needs invalidation across instances. Not implemented.
* **Revocation cache:** would delay revocation propagation. The current per-request lookup is
  the contract; not implemented.
* **Argon2 relaxation:** `token` is 23 rps on Windows / 53 rps on Linux because of client-secret
  verification; changing the KDF parameters or caching verified secrets trades security for
  throughput. Not implemented.
* **Flow query reduction:** the interactive path is 50 statements; the interaction read/consume,
  session/auth-code writes, org/role reads and audit chain are all part of the current semantics.
  A merged query set needs a transaction/consistency design, not a benchmark-driven edit.

### Regression check

`bun run bench:compare --baseline <json> --candidate <json> --threshold X` compares scenario
P50/P95/P99, throughput, error rate, queries per request, the rate-limit ramp, pool cold/hot/mixed
latency and hit rates, activation connections, connector queries and app-pool latency. CI runs it
non-blocking against the committed smoke baseline with a 20% threshold, archives the JSON/text and
writes the comparison to the job summary.

## Batch E — Security debt and two capacity questions

Batch D closed the capacity line. This batch fixes an account-takeover path in social sign-in,
checks the neighbouring surfaces for the same class of defect, and re-runs the request-path
profile whose fixtures predate the Batch D mailer. No request-path semantics change.

### Google ID token verification

Before, the Google callback read the `id_token` without checking its signature and took `sub`,
`email` and `email_verified` from the payload. With `auto_link_verified_email`, a forged payload
naming an existing address was enough to sign in as that account. The callback now:

* fetches Google's JWKS (`https://www.googleapis.com/oauth2/v3/certs`; the dev/CI mock's
  `/google/jwks` outside production), caches it for one hour per process and serialises refreshes
  behind a mutex;
* refreshes once when the token's `kid` is not in the cached set — the rotation path — and falls
  back to the stale set only when a refresh fails; if no key then matches, the sign-in fails;
* accepts **only** `alg=RS256` before selecting a key, so `none`, `HS256/384/512` and an ES256
  token minted by our own issuer are refused (algorithm confusion). A JWK whose `alg` is not
  RS256 is refused too;
* requires `kid`, `exp` (60 s leeway), `aud` equal to the connector's client id (string or array),
  `iss` one of the two Google spellings, `iat` within [now − 10 min, now + 60 s] and the `nonce`
  minted into the state row;
* builds the identity (`sub`, `email`, `email_verified`, `name`) from the verified token only;
  a boolean `email_verified=true` is required before an unlinked identity may attach to an
  existing address. Google no longer reads userinfo.

GitHub has no equivalent path: it exchanges the code for an access token and reads `/user` plus
`/user/emails`, where only an entry that is both `primary` and `verified` supplies an address. There
is no unsigned token to verify there.

Negative coverage, step 59 unless noted:

| token / request | expected | what it proves |
|---|---|---|
| `alg=none` | 502 | unsigned tokens are refused before key lookup |
| `HS256` signed with public material | 502 | algorithm confusion is closed |
| rogue RSA key under a published `kid` | 502 | the signature is actually checked |
| wrong `aud` | 502 | a token minted for another client cannot be replayed |
| wrong `iss` | 502 | another issuer cannot be substituted |
| `exp` in the past | 502 | expired tokens are refused |
| unknown `kid` | 502 after one refresh | an attacker cannot name an unpublished key |
| `nonce` from another flow | 502 | a captured token cannot be replayed |
| `email_verified=false`, unlinked | 403 `MONACA_SOCIAL_UNLINKED` | no auto-link to an existing address |
| published key added after the cache filled | 302 → token 200 | `kid` rotation works without the TTL |

Unit tests in `monaca-crypto` refuse `none`, `HS256`, an ES256 token under the RS256 verifier and an
unknown `kid` (`cargo test -p monaca-crypto`).

### State/CSRF and link policies

The callback already redeemed a server-side, single-use `state` with a conditional
`UPDATE … WHERE consumed_at IS NULL AND expires_at > now()`, so concurrent or repeated callbacks
have exactly one winner. It now also mints an `HttpOnly`, `SameSite=Lax`, path-scoped
`monaca_social_state` cookie and requires the callback to carry the same id before redeeming the
state. A callback URL copied to another browser is `400` and audited `state_invalid`; a replay is
`400` for the same reason; a wrong/malformed state is `400`. PKCE `S256` and the Google `nonce`
remain part of the same flow. No hole found.

Both binding policies only run for an unlinked provider subject, and both require a verified
address:

* `auto_link_verified_email` links or creates only after `email_verified=true`.
* `confirm_link` parks the interaction and hands out a one-time, expiring token; `POST …/confirm`
  still requires a verified address, refuses a subject already linked elsewhere and finishes the
  sign-in. The token is unguessable, single-use and is the CSRF token for that POST. A disabled
  connector is `404`. The check consumes the token before testing `enabled`, so a disabled
  connector burns a pending confirmation; fail-closed, no bypass, left as is.
* `create_new_only` refuses any existing address with `409 MONACA_SOCIAL_EMAIL_TAKEN`; the
  per-tenant unique `lower(primary_email)` closes the create race.
* An unrecognised `link_policy` string on input falls back to `confirm_link`, not to auto-link.

Residual trust boundary: all three policies trust the configured provider's `email_verified`
assertion. A connector that can assert an arbitrary verified address can still be linked by the
browser that starts the flow. That is why the built-ins only take GitHub's `primary && verified`
entry and Google's verified `id_token`.

### `/internal/*`

Every internal handler now takes an `InternalAuth` extractor as its first argument:
`/internal/audit` (GET and POST), `/internal/tenants/{slug}/jwks`, `/internal/tenants/{slug}/issuer`,
`/internal/health` and (dev/CI only) `/internal/mail`. The extractor runs the shared-secret
comparison with the constant-time byte loop before the path, query or JSON extractors, so an
unauthenticated request with a malformed body is `401`, not `422`, and the endpoint shape stays
hidden. A router middleware was tried first and leaked onto `/mcp/demo` after the internal router
was merged, which is why the authentication is an extractor. CI stage 2 loops every endpoint
without the secret expecting `401`; e2e steps 4 and 4b cover the gateway/server pair. No hole found.

### Request-path profile after the Batch D mailer

The Batch C full profile was captured while the mailer still scanned every tenant. It was re-run
with the `8f1a03e` binary and the same fixtures (200 tenants / 198 extra / 200 accounts /
20 clients / 1000 iterations):
`docs/bench/results/full-after-security-windows-2026-11-04.json`, comparison
`full-compare-after-security-windows-2026-11-04.json`.

| path | P50 before → after | P95 before → after | P99 before → after | rps before → after | DB queries |
|---|---:|---:|---:|---:|---:|
| `authorize` | 4.94 → 3.77 | 8.41 → 6.35 | 16.29 → 8.03 | 169 → 237 | 7.0 → 7.0 |
| `token` | 42.31 → 50.12 | 53.18 → 57.87 | 66.84 → 67.55 | 23 → 20 | 4.0 → 4.0 |
| `userinfo` | 2.62 → 2.84 | 4.77 → 5.26 | 5.39 → 6.25 | 345 → 313 | 5.0 → 5.0 |
| `management` | 3.73 → 3.55 | 6.46 → 5.80 | 15.84 → 6.51 | 232 → 262 | 7.0 → 7.0 |
| `management-revoked` | 2.00 → 1.88 | 4.38 → 3.88 | 5.47 → 4.48 | 431 → 471 | 3.0 → 3.0 |
| `flow` | 101.03 → 102.44 | 132.65 → 117.44 | 182.69 → 124.27 | 10 → 10 | 50.0 → 50.0 |

Queries per request are unchanged; the mailer change is not on the request path. `authorize` and
`management` P99 halved because the background sweep no longer competes for the tenant pool cache.
`token` P50 moved 42 → 50 ms, under the comparison's 20% threshold and inside the Argon2
verification variance (the same path was 19–24 ms on the CI Linux runner). The full report's pool
section is not comparable with Batch C: its schema changed in Batch D, and this run's pool phase
overlapped a local `cargo test`/`tsc`; use the Batch D `scale` report for pool trends.

### All tenants with a connector

The worst case for the control index is every tenant having a connector. `bun run bench --profile
scale --only-pool --all-connectors` builds 400 tenant databases, gives each an enabled HTTP
connector, and measures the 400-tenant pool phase:
`docs/bench/results/scale-all-connectors-windows-2026-11-04.json`.

| metric | value |
|---|---:|
| activation connections, base → peak (6.7 s) | 4 → 25 |
| connections after cold / hot / mixed | 189 / 186 / 110 |
| cold P50 / P99 | 282.9 / 601.4 ms |
| hot P50 / P99, hit rate | 3.4 / 100.9 ms, 98.5% |
| mixed P50, hit rate | 198.0 ms, 70.7% |
| control-index / `tenant.email_connector` statements, 164 s | 3 / 561 |
| errors | 0 |

The index cannot narrow a tenant set in which every row matches: the poller still opens a pool
per tenant every tick, and the 64-entry cache rations what it keeps. The measured connection peak
was **189** (the activation window caught only the first 25; the peak appears after the cold sweep).
That is well below the bench's `max_connections=500` and the dev compose's 400, so the connection
budget is not breached at these defaults. The cost shows up as cadence and latency instead: three
index queries in 164 s means a tick takes tens of seconds, not five; hot P99 spikes to ~100 ms and
mixed P50 is ~198 ms while the poller evicts and reopens pools (the tenant-pool mutex is held across
`connect`).

Configuration advice, without changing semantics:

* Connections: `max_connections >= MONACA_TENANT_POOL_CACHE × MONACA_TENANT_POOL_SIZE + headroom`
  still describes the retained pools (~128 live at cache 64 × size 5). At 400 all-connector tenants
  the observed peak was 189, so a 400-connection ceiling has headroom; do not shrink it to the
  ~128 steady figure.
* Cadence: when the connector count approaches the tenant count, expect the poller's 5 s cadence to
  degrade roughly with N × pool-connect time. Lowering `MONACA_TENANT_POOL_SIZE` reduces live
  connections per pool; raising `MONACA_TENANT_POOL_CACHE` stops the churn but raises retained
  connections to ~2 per pool (not viable for 400 tenants on a 400-connection database). Giving the
  poller its own connection budget or process is a design change outside this batch.
* Latency: the cache mutex is held across pool `connect`, so a churning poller adds cold-request
  P99. Moving the connect outside the lock is a shared-mechanism change, not done here.
  (**Closed in Batch F** — see below.)

## Batch F — pool single-flight, per-IP gate, contract and console

Batch F moves one shared mechanism (the tenant-pool cache) and adds three pieces of surface: a
per-IP request gate, a console page for the existing rate limits, and typed OpenAPI schemas for the
management resources an SDK actually calls. No request-path semantics change.

### Tenant-pool single flight

Before, `Store::tenant_pool` held the cache mutex for the whole `connect`: every lookup for another
tenant waited behind the pool being opened, and a churning workload (the mailer visiting 400
connector tenants) turned that lock into a request-path bottleneck (`lookup_avg_ms` 41 ms on the
cold sweep). Each cache entry now holds an `Arc<tokio::sync::OnceCell<Result<PgPool, StoreError>>>`;
the map lock covers only the lookup and the insertion. The caller that installs the cell runs
`connect` outside the lock; every concurrent caller for the same tenant awaits that one attempt.
When the attempt fails, all of those waiters receive the same error and the entry is removed — a
request that arrives *after* the failure starts a new attempt, so a failing database is not
hammered by a retry burst. In-flight entries are never chosen for LRU eviction, so a concurrent
lookup cannot create a second pool for the same tenant.

The pool DSN, `max_connections`, timeouts and every caller are unchanged. Suspension, key rotation
and revocation are read from the tenant row and tables on each request; none of them is cached in
the pool entry, so the time at which a suspension or revocation takes effect does not move. New
unit tests in `monaca-store` cover one shared attempt for two callers, the same error reaching a
waiter, the failed entry being dropped, and a later request retrying.

Both fixtures below run `bun run bench --profile scale --only-pool --reuse`, 400 tenants, pool size
5, cache 64, on the same Windows host. The four reports are
`docs/bench/results/pool-{before,after}-{regular,all-connectors}-windows-2026-11-05.json`.

| fixture | metric | before | after |
|---|---|---:|---:|
| regular 400 | cold P50 / P99 | 258.4 / 530.2 ms | 315.8 / 911.3 ms |
| regular 400 | hot P50 / P99 | 1.8 / 31.8 ms | 1.7 / 4.6 ms |
| regular 400 | hot / mixed hit rate | 100% / 60% | 100% / 60% |
| regular 400 | mixed P50 | 219.1 ms | 223.6 ms |
| regular 400 | connections after cold/hot/mixed | 128 / 128 / 128 | 128 / 128 / 128 |
| all connectors 400 | cold P50 / P99 | 474.3 / 1728.6 ms | 329.4 / 945.3 ms |
| all connectors 400 | hot P50 / P99 | 6.3 / 148.9 ms | 5.4 / 15.7 ms |
| all connectors 400 | hot / mixed hit rate | 98.1% / 71.0% | 99.0% / 71.5% |
| all connectors 400 | mixed P50 | 285.2 ms | 342.4 ms |
| all connectors 400 | lookup avg, cold/hot/mixed | 41.0 / 4.2 / 35.5 ms | 0.001 / 0.002 / 0.001 ms |
| all connectors 400 | connect avg, cold/hot/mixed | 315.3 / 272.2 / 195.5 ms | 194.5 / 65.3 / 189.1 ms |
| all connectors 400 | phase duration | 297.8 s | 200.4 s |
| all connectors 400 | connections after cold/hot/mixed | 189 / 185 / 108 | 188 / 188 / 128 |

The mechanism being gone shows up in `lookup_avg_ms` (41 → 0.001 ms) and in hot P99 (149 → 15.7 ms
with all 400 connectors active). The mixed phase is a churn test, not a cache-hit test: each
cold request inserts a pool and the LRU eviction that follows removes a hot entry, so roughly half
of the measured hot requests are misses by construction and the p50 tracks `connect` time. Its
+20% move in the all-connector fixture (p95 573.7 → 524.8 ms, p99 671.7 → 677.9 ms) is within the
run-to-run spread of that phase; the warm regular fixture moved 219.1 → 223.6 ms (+2%). Cold
numbers are noisier still (the regular before/after swap direction), because each run's first
sweep opens 400 pools on a machine that also had other work.

### Per-IP request gate

The tenant and client layers count in PostgreSQL so every instance shares them; an IP layer cannot
follow that pattern. There is one row per (address, endpoint) for the whole internet, which would
mean a write on every unauthenticated request and a table whose growth is outside the deployment's
control. The gate therefore counts in a **bounded, per-process** map: fixed 60 s windows,
16,384 entries, oldest window evicted when full, IPv6 keyed by its `/64` network so a client
cannot rotate its interface identifier past the limit. It covers `authorize`, `token` and the
`interaction` POSTs (sign-in, sign-up, consent, abort, MFA and passkey verification), where an
unauthenticated caller can force expensive work; `/v1` remains protected by its admin token and
the tenant/client layers. The default is 600/min and `MONACA_IP_RATE_LIMIT_PER_MINUTE=0` disables
it. It is a flood gate, not a deployment-wide quota: two instances each allow up to the limit. A
rejected request returns the existing `429` + `Retry-After` contract (`MONACA_TOO_MANY_ATTEMPTS`);
the ceiling and the window are exposed on `GET /v1/rate-limits` as `ip`.

`X-Forwarded-For` is attacker-controlled unless the socket peer is a configured proxy.
`MONACA_TRUSTED_PROXY_CIDRS` is the boundary: outside production it defaults to loopback (the dev
and CI gateway is on the same host); in production it defaults to **empty**, and an empty list
means the header is ignored and the peer is the client (with a startup warning). When the peer is
trusted, the header is read right to left, trusted hops are skipped, and the first untrusted address
wins, so a forged value at the left cannot outweigh what the last proxy saw. Unparseable entries are
skipped and an unusable header falls back to the peer. The dev gateway appends the peer address it
observed, so a browser cannot pre-fill the header. IPv4-mapped IPv6 peers are normalised before
matching either an IPv4 CIDR or the bucket key.

Negative and positive coverage: unit tests in `client_ip.rs` (untrusted peer ignores a forged
header, trusted peer adopts it, forged prefix loses to the rightmost address, unparseable header
falls back, IPv4-mapped peer matches an IPv4 network) and in `ip_limit.rs` (per-address and
per-endpoint buckets, window reset, `/64` aggregation); acceptance step 66 reads the configured
limit, sends `limit+1` token requests for a nonexistent tenant from distinct addresses via
`X-Forwarded-For`, and checks the first `404`, the final `429` + `Retry-After`, a different address
still reaching `404`, the same address on `authorize` still reaching `404` (separate bucket), and
the header shape of the `429`.

### Console rate-limit page

`/rate-limits` in the existing console shows the four built-in endpoint defaults
(`authorize`, `token`, `userinfo`, `management`), the per-IP layer and its scope, the configured
tenant/client overrides with add/delete, and the live counters with a `Limited` / `OK` badge and
the retry hint. A save replaces the whole override list, which is the API's semantic; the page
therefore also clears an override by deleting its row. It reads and writes through the existing
BFF (`GET`/`PATCH /bff/api/rate-limits`), uses the shared TanStack Query keys and i18n strings, and
has a mock implementation so the console can be developed without a server. It is reachable from
the sidebar and needs no new deployment knob.

### Typed OpenAPI for the management resources

The document already listed every mounted path; the management resources a third-party SDK
actually provisions were still summary-only. This batch gives 21 operations real request and
response schemas (utoipa `ToSchema` view structs, `IntoParams` for the list query):

| family | operations | why |
|---|---|---|
| accounts | `GET`/`POST /v1/accounts`, `GET`/`PATCH /v1/accounts/{id}` | the user lifecycle every tenant integrates first; `roles` is a typed sub-object |
| roles | `GET`/`POST /v1/roles` | tenant-role provisioning is needed to create accounts with a role |
| sessions | `GET`/`DELETE /v1/accounts/{id}/sessions`, `DELETE …/sessions/{session}` | session/device inventory and revocation is the operation support desks call |
| clients | `GET`/`POST /v1/clients`, `GET`/`PATCH /v1/clients/{client}`, `POST …/secret` | application registration, rotation and the one-time secret response |
| orgs | `GET`/`POST /v1/orgs`, `GET`/`PATCH /v1/orgs/{org}` | tenant-level organization provisioning |
| connectors | `GET`/`POST /v1/connectors`, `PATCH /v1/connectors/{connector}` | social sign-in configuration, including the built-in provider mapping |
| rate limits | `GET`/`PATCH /v1/rate-limits` | the document the console page consumes, now including `ip` and `status` |

Delete operations, membership/invitation/agent/grant/audit/webhook/email/SSO/resource families
keep their summary-only overlay entries; they are the next slice rather than a 70-operation sweep.
`packages/sdk/src/schema.gen.ts` is regenerated from `spec/openapi.json`, so the SDK gains the same
types, and the codegen drift check compares both.

### Mailer cadence at 400 connectors

Not changed in this batch. Today one loop visits tenants sequentially every 5 s
(`POLL_INTERVAL`), claims up to 20 rows per tenant, and posts them one at a time. With all 400
tenants carrying a connector a tick takes ~100 s in the bench (2 ticks in 200 s), and
`MissedTickBehavior::Delay` simply starts the next tick late; delivery latency is unbounded when
the backlog grows. The options, with their real costs:

| option | change | cost | verdict |
|---|---|---|---|
| lower `MONACA_TENANT_POOL_SIZE` | 5 → 2 shrinks each pool's live connections | cuts tenant-request concurrency (bursts queue behind 2 connections) and does **not** remove the 400 sequential visits, so a tick stays ~100 s | emergency lever for a connection ceiling only |
| poller budget | visit tenants with bounded concurrency (8–16) and stop claiming at a per-tick deadline, resuming from a round-robin cursor next tick | needs a connection budget for the concurrent pools (e.g. 16 × 2 = 32 extra), provider rate limits must be respected, delivery order per tenant still FIFO | **recommended**; bounds latency to one deadline + one batch and keeps the connection peak measurable |
| separate poller process/instance | a dedicated worker running `SKIP LOCKED` claims, own pool cache and connection budget | another deployment unit and config surface, still ~128–400 connections, and no benefit at 400 tenants beyond isolating the poller from the request path | do it when tenant count or provider throughput outgrows one worker |

The recommendation is the poller budget first: it is a local change, it preserves `SKIP LOCKED`
semantics for multiple workers, and it turns "a tick takes 100 s" into a declared deadline that
the next tick continues from. `MONACA_TENANT_POOL_SIZE` stays an operational knob, not a fix.

### Verification

Local: `cargo test -p monaca-store` (19 tests, including the three new cache tests),
`cargo clippy --workspace --all-targets` (no new warnings in the changed files),
`bun run typecheck`, `bun test` (329 tests), `bun run build`, and the acceptance walk-through on a
fresh database (68 steps, all pass; the four skips are the `/mcp/demo` steps and the two
restart/multi-instance steps that need environment this local shell does not export). CI is not
run in this batch because the branch was not pushed.

## Batch G — poller budget and KEK rotation

Batch G bounds the mailer tick and makes the KEK rotatable. Both changes are on the mailer and
sealed-data paths; no request-path semantics change.

### Mailer budget

The poller keeps its 5 s interval, but a tick now stops *starting* tenant visits after a 5 s
budget, runs up to 8 visits concurrently, claims each outbox row immediately before its send, and
carries a round-robin cursor across ticks so a tenant that sorts late cannot be skipped forever.
Each provider call has its own 5 s timeout (the shared client's 10 s would let one hung provider
hold a worker for two ticks). A row claimed before the deadline is always attempted, so a
deadline cannot burn an attempt without a provider call; an in-flight visit finishes at most one
pool acquisition (10 s) plus one delivery timeout (5 s) after the budget.

Fixture: the 400-tenant all-connector scale fixture, one queued mail per tenant, embedded
PostgreSQL with durability off, same Windows host. `bun scripts/bench/mailer.ts`; reports are
`docs/bench/results/mailer-before-windows-2026-11-05.json` and
`docs/bench/results/mailer-after-windows-2026-11-05.json`.

| metric | before (sequential loop) | after (8 workers, 5 s budget) |
|---|---:|---:|
| longest tick | 120.1 s | 7.4 s |
| delivery latency P50 | 58.6 s | 46.2 s |
| delivery latency P99 | 117.5 s | 144.1 s |
| delivery latency max | 120.0 s | 149.3 s |
| connections peak | 129 | 124 |
| delivered | 400 / 400 | 400 / 400 |

The tick is now bounded independently of the tenant count; the sweep is not, because every tenant
still pays a pool open. The shared pool cache holds 64 pools while the fixture indexes 400 tenants,
so a sweep re-opens roughly 336 pools, and that cost dominates both binaries. P50 improved; P99
regressed by 23%, which is the honest cost of spreading the same connect work over many small
ticks instead of one long pass. A 16-worker experiment was worse (P99 214.8 s, tick 15.6 s,
381/400 delivered inside 240 s) and is not the configuration kept.

Failure path: holding one tenant's provider for 30 s kept the longest tick at 11.9–17.9 s across
two runs (the block is one pool acquisition plus the 5 s provider timeout, not the 30 s hold), and
the other tenants kept being visited while that row was retried and eventually abandoned at five
attempts. Throughput is lower while a worker is held — 394 of 400 mails in 300 s in the cleaner
run — because one of the eight slots is out of service; the budget bounds the tick, not the total
sweep. The way to improve the sweep is a poller with its own warm pool cache (the
separate-process option), which is the next step when the connector set outgrows the shared
cache.

The connection budget is `(MONACA_TENANT_POOL_CACHE + 8) × MONACA_TENANT_POOL_SIZE + headroom`;
`deploy/README.md` and `compose.dev.yml` carry the formula (360 tenant connections at the
defaults).

### KEK rotation

The KEK derives each tenant DEK by SHA-256, so a rotation re-seals values rather than re-wrapping
a stored DEK. No schema change was needed and none was made: the key reference is **trial
decryption, current key first and the retiring key second**, not a stored key id. AES-GCM's
authentication tag makes a wrong key fail rather than return other plaintext, and two keys is a
bounded, offline-only cost.

`MONACA_KEK_PREVIOUS` keeps the retiring key configured; `monaca-server rewrap` walks every
sealed column (signing keys, `credentials` rows of kind `totp`/`passkey`, pending TOTP
enrollments, social/SSO/email connector secrets, webhooks, the CAPTCHA secret, pending social
state verifiers) plus the control-plane `clusters` DSNs. Each row is opened with either key and
re-sealed under the current one with a compare-and-swap on its previous bytes. A value that
already opens with the current key is skipped, so an interrupted run resumes by being run again;
a value a concurrent writer replaced is skipped, not overwritten; a value that opens with neither
key is reported by table and row and makes the command exit non-zero.

The drill (`scripts/verify-kek-rotation.ts`, wired into the e2e job) creates an account, a TOTP
factor and an email connector under key A, restarts with key B current and A previous, runs
`rewrap`, then restarts with only B. It passed 14 checks: a management token is minted (signing
key), the account still signs in, a locally computed TOTP code completes the flow and mints
tokens (TOTP seed), the mailer delivers a password-reset mail with the connector's bearer secret
(connector secret), and the connector row is readable. `rewrap` moved 5 values (3 tenant + 2
cluster DSNs) with 0 failures; a second run is a no-op by construction.

### Verification

`cargo test -p monaca-crypto -p monaca-store` (51 + 19 tests, including the rotation and
single-flight tests), `bun run typecheck`, the local KEK drill (14/14), and the mailer experiments
above. The pushed Batch F commit's CI is the last full run; Batch G's CI is observed after the
push and reported with the run number.

## Batch H — poller isolation and the rest of the sealed surface

Batch H gives the mailer its own connection budget and cache, exercises every sealed column the
rotation drill previously only walked, and starts the one-command operations acceptance.

### A second tenant-pool cache for the poller

The P99 regression in Batch G was not the tick bound: it was cache churn. The pool cache held 64
pools while the fixture had 400 connector tenants, and the mailer's sweep re-opened ~336 pools
every pass, evicting the request path's working set on the way. `Store::separate_tenant_cache`
builds a second cache over the same control and provisioning pools; the server keeps one for the
request path (`MONACA_TENANT_POOL_CACHE`, 64 × 5) and one for the mailer
(`MONACA_MAILER_POOL_CACHE`, 128 × `MONACA_MAILER_POOL_SIZE`, 1). A poller visit runs its queries
in order, so one connection is enough, and a 128-entry cache keeps that connection through the
visit's three lookups. `MONACA_MAILER_TENANT_CONCURRENCY` defaults to 8 (bounded 1–32).

Fixture and command unchanged: 400-tenant all-connector scale fixture, one queued mail per tenant,
embedded PostgreSQL, same Windows host, `bun scripts/bench/mailer.ts`. The benchmark now warms a
request-path tenant (`demo`) before the sweep and probes it every 200 ms while the mail runs, so
"the sweep did not disturb the hot path" is measured rather than argued. Reports:
`docs/bench/results/mailer-{before,after}-hot-windows-2026-11-05.json`.

| metric | before (Batch G, shared cache) | after (separate cache, 8 visits) |
|---|---:|---:|
| longest tick | 8.1 s | 7.4 s |
| delivery P50 | 46.3 s | 35.2 s |
| delivery P99 | 167.5 s | **106.9 s** |
| delivery max | 328.0 s | 107.4 s |
| hot-path P50 | 2.3 ms | 2.5 ms |
| hot-path P99 | 80.6 ms | **35.4 ms** |
| hot-path max | 488.4 ms | 118.9 ms |
| hot-pool hit rate | 77.7 % | **100 %** |
| connections peak | 122 | 129 |
| delivered | 400/400 | 400/400 |

The before run is the same fixture and the same probe loop against the Batch G binary; its earlier
148 s sweep (without request-path load) is the number in the Batch G table, and it rose to 328 s
once the probe exercised the shared cache. After the split, the sweep completes in 108 s and the
request pool for `demo` never misses. Configurations that were measured and rejected:

| configuration | result | why rejected |
|---|---|---|
| separate cache, 8 visits, poller cache 64 | 306/400 in 300 s, tick 14.8 s | a visit's three lookups race evictions; each visit re-opened pools |
| separate cache, 16 visits, cache 128 | P99 146.8 s, peak 130 | more concurrent pool opens slow each open; no throughput gain |
| separate cache, 4 visits, cache 128 | P99 105.9 s, max 165.4 s | meets P99 but below the requested 8–16 band and a worse tail |
| slow provider held 30 s | tick max 8.5 s, 399/400 in 320 s, hot P99 73 ms | the hang occupies one worker for one delivery timeout per attempt; only the held tenant's row stays unpublished |

The connection formula is now
`MONACA_TENANT_POOL_CACHE × MONACA_TENANT_POOL_SIZE + MONACA_MAILER_POOL_CACHE ×
MONACA_MAILER_POOL_SIZE + headroom` (455 at the defaults), so `compose.dev.yml` starts PostgreSQL
with `max_connections=500`. The measured peak is 129, seven above the Batch G peak: the split did
not buy latency with a connection surge. What did **not** change: the sweep still opens one pool
per tenant (400 per full pass). The remaining reduction needs a poller with a warm, long-lived
connection set or a control-plane pending-mail index; neither is in this batch.

### The sealed surface beyond signing keys and TOTP

`scripts/verify-kek-rotation.ts` now creates a webhook subscription, a GitHub-shaped social
connector, a CAPTCHA configuration and a parked social round-trip under key A, rotates to B with A
previous, re-wraps, then restarts with only B. The drill proves:

* the webhook's signing key produces a valid `x-monaca-signature` before and after the rotation;
* the social connector's client secret is posted to the provider's token endpoint, and the parked
  social state verifier still completes its callback after the re-wrap;
* the CAPTCHA secret is what the server sends to siteverify, and the sign-in still succeeds;
* the email connector secret still delivers a reset mail;
* for seven sealed columns (signing key, TOTP seed, email/social connector secrets, webhook secret,
  CAPTCHA secret, social state verifier) the old KEK opened the bytes before rotation and **fails**
  to open them afterwards, while the new KEK opens them. That is the negative control: the rows
  really moved, rather than both keys happening to work.

The drill passes 36 checks. `rewrap` migrates 8 tenant values plus the 2 cluster DSNs in this
fixture; the additional business flows write the remaining sealed columns.

### One-command operations acceptance

`deploy/verify-ops.sh` (delegating to `scripts/verify-ops.ts`) runs the deployment sequence an
operator otherwise assembles from four scripts: empty database → `migrate` → `bootstrap` → seed an
account and an email connector through the API → `deploy/backup.sh` for the control and tenant
databases → drop and restore both into fresh database objects with `deploy/restore-drill.sh` →
start the server against the restored copy and verify the account and connector → rotate the KEK →
`rewrap` → restart with only the new key → verify again. Any failing step exits non-zero; the
report is `.monaca/reports/ops-verify.json`. It is wired into the CI e2e job after the acceptance
walk-through, so a change to a deploy script that breaks a step turns the job red.

### Verification

`cargo test -p monaca-store -p monaca-server`, the mailer measurements above, the local KEK drill
(36/36), and the CI e2e job (acceptance + KEK drill + ops acceptance). CI run numbers are reported
with the batch summary.

## Batch I — contract truth, production defaults and tenant lifecycle

### The OpenAPI claim, the KEK statement and the phone placeholder

`spec/openapi.json` had 67 paths while the router mounts 106 non-internal paths. The overlay now
registers every mounted path and method outside `/internal/*`: the account self-service surface,
the interaction sub-steps, the public social/SSO callbacks, the alternate discovery path and the
missing role-assignment operation. The generated document is 110 paths / 152 operations, and
`packages/sdk/src/schema.gen.ts` was regenerated from it. The contract (§6.5) now states the
coverage precisely: paths/methods complete outside `/internal/*`, response schemas still
incremental, and `/internal/*` deliberately absent.
### 两条只有编译器才会告诉你的仓库规约

1. **动态拼出来的 SQL 必须走 `q(...)`。** `format!` 直接拼进 `sqlx::query` 会触发自定义 lint
   （`dynamic SQL strings should be audited for possible injections`），整个 CI 拒绝编译。
   静态字符串不需要包。R4-06 的存储层因此重写了一次。
2. **tenant 层迁移不能引用 org schema 的表。** agent、member、grant 这些对象属于 org schema，
   tenant 层的迁移里写 `REFERENCES agents(id)` 会在建库时失败，连带所有需要建库的测试一起红。
   跨 schema 的一致性由应用检查（例如换 token 时校验 agent 是否存在），不由外键保证。

## 现状盘点 — 还剩什么，以及为什么它还没做

**已交付 53/77**（状态列写「已实现」或「已关闭」的行）。下面是剩余项按**阻塞类型**分组，不是按优先级——
在 P0 已经清零之后，真正决定顺序的是「这一条能不能在本环境拿到可重跑的证据」。

### A. 需要外部服务或基础设施（本仓库改不动）

| 行 | 缺什么 |
|---|---|
| R1-09 | OpenID Foundation 一致性套件的运行与存档，依赖外部测试环境 |
| R11-03 | WAL 归档与 PITR 演练，需要对象存储与可回滚的数据库实例 |
| R11-04 | KMS/Vault 托管 KEK，需要真实 KMS |
| R11-06 | 生产边缘分流，需要多进程/多机拓扑 |
| R12-04 | 真实负载均衡下的多实例验收，需要跨机部署 |

### B. 需要先落契约（写代码之前必须先定义语义）

| 行 | 待定义 |
|---|---|
| R1-10 | Client ID Metadata Documents 的 M2 契约形状尚未定义 |
| R12-06 | 缓存失效的**延迟上限**必须先写进契约，否则「实测吊销传播」没有判定标准 |

### C. 大型特性（一轮做不完，需按切片推进）

R5-01（Cedar 策略引擎）、R5-02（实例级 RBAC/ABAC）、
R3-06（账户合并）、R4-01（SAML IdP 模式）、R6-06（审计链批量封签）。

**已在本环境完成的部分**：R4-06（工作负载身份联邦，ADR 0009）、R5-03（资源族授权，ADR 0010）、
R2-04（风险驱动 step-up，ADR 0011）——三者都是「本地能造出证据」的类型：mock IdP 签外部 JWT、
窄凭据打两个资源族、注册 totp 后比较两种浏览器的行为。**下一件同类工作应优先挑仍能这样验证的**，
而不是挑需要真实基础设施的。

### D. 协议补充（单条、可验证，但要动 authorize/token 主链）

R4-02（IdP-initiated SSO）、
R4-03（SAML 签名 AuthnRequest）、R4-04（加密断言）、R4-05（CAS）、R6-07（Biscuit）。

**动主链的改动请先读 docs/handoff/r1-05-step-up.md**：那里记着两个只有实机才能发现、
单测完全覆盖不到的 bug（消费顺序、mfa_satisfied 从未置位），以及「派发 CI 后必须读到最后」。

### E. 部署与工具

R12-01（Helm chart）、R12-03（mailer 暖连接集）。

### 已经验证过、不要再重复验证的

- **R12-05**：SET LOCAL 在 PgBouncer 事务模式下的语义，四条结果在 docs/architecture.md 的连接池一节。
- **R11-07**：限流配置的 5 秒每进程窗口与共享计数器行，docs/contracts/m0.md §6.2。
- **R7-02**：控制台只读守卫由 use-can-write.test.ts 的四条断言守着，其中一条专门防「把刷新按钮也禁掉」。


## 验证纪律 — 从 R1-05 的两次返工里提炼

这一节不是计划，是操作规则。R1-05 用了三轮才落地，两轮代价都来自流程而不是设计。

**1. 派发 CI 后必须读到最后一个 job，尤其是 `e2e`。**
R1-05 第一次合并（`cfd6638`）的 `e2e` job **失败**了，三十多步报同一句
`409 interaction already consumed`（`browser flow`、`session & logout`、`roles`、`applications`、
`api resources`、`org …`、`enterprise SSO`、`mandatory MFA`）。我派发后没读结果，转去验证机，
在那边发现同一个 409 就回退了——**测试早就喊过，只是没人听**。
`check`/`test`/`build` 绿不等于 CI 绿；覆盖交互流程的 job 恰好跑得最久。

**2. 「CI 绿」和「功能可用」是两个断言。**
同一个提交：编译通过、全量单测通过、四平台构建通过，而登录流程整体不可用。单测覆盖不到
`crates/monaca-server` 的交互链；那一条由 `scripts/e2e/skeleton.ts` 覆盖（三十多处 sign-in）。

**3. 改交互流程前，先跑两分钟的探测脚本。**
`/opt/monaca-dev-e2e/r105c.sh`（起服务 + 建客户端 + 一次 authorize + 一次 sign-in）能在一分钟内
复现这类断裂，比等一轮 CI（10–13 分钟）快一个数量级。**先红，再改；改完让它变绿**，然后才去排队 CI。

**4. 验收证据要能被别人重跑。**
只在验证机上跑过、没有脚本留在仓库里的断言，等同于没有。R1-04 的令牌形状因此被抽成纯函数 + 4 个单测，
随每次 CI 执行——那是这两轮里最值钱的一次改动。


`deploy/README.md` said KEK rotation was unsupported. It now describes the real three-step
procedure (new key + `MONACA_KEK_PREVIOUS`, `monaca-server rewrap`, restart with only the new key)
and names what is not supported: a KMS-hosted KEK, automatic/online rotation, per-ciphertext key
ids and rotating while an instance still runs with only the old key.

`account_identifiers.kind` accepted `phone` although no phone flow existed. `tenant.sql` now
allows only `email` and `username`; `tenant_49` replaces the check on existing databases and
raises if a phone row exists instead of deleting data. The control state check gained `archived`
in `control_3`.

### The least-privilege request path is the default

`serve` now requires `MONACA_APP_DATABASE_URL`, and `bootstrap` creates/updates the login
`LOGIN NOINHERIT`, revokes `CONNECT … FROM PUBLIC` on every tenant database, grants the tenant
schema and every org role. Before binding the listener, `serve` proves the login exists, is not a
superuser, is `NOINHERIT`, and can read `tenant.accounts` in an active tenant. The only path back
to the control DSN is `MONACA_ALLOW_SUPERUSER_TENANT_POOLS=1`, written explicitly; there is no
implicit fallback. Administrative subcommands use an internal owner switch, never the environment.

CI runs both refusals (Stage 0d): a superuser DSN exits non-zero naming the variable and "superuser",
and an unprovisioned role exits non-zero naming the variable and the role. The real message from
the local run was:

    MONACA_APP_DATABASE_URL: role `postgres` is a superuser; MONACA_APP_DATABASE_URL must name
    a least-privilege login, not the control or admin DSN
    MONACA_APP_DATABASE_URL: role `missing_app` does not exist; run `monaca-server bootstrap` ...

`deploy/backup-all.sh` is the recurring backup: one timestamped directory with control and every
`mt_*` database, a manifest, retention pruning (`MONACA_BACKUP_RETENTION_DAYS`, default 14) and
a `BACKUP FAILED:` line forwarded to `MONACA_BACKUP_ALERT_COMMAND`. `deploy/README.md` gives an
hourly cron example and the honest recovery numbers: no WAL/PITR, so RPO is the schedule interval
(up to one hour plus dump time with the example, unbounded without a scheduler); RTO was 1.9 s for
the near-empty CI fixture, dominated by database size in production. CI Stage 0e proves both
dumps and a retention prune.

### Tenant lifecycle

`monaca-server tenant create|suspend|resume|archive` is the offline entry point, every subcommand
with `--dry-run`. `create` provisions the tenant, default `acme` org, admin account and two clients
(management and public sign-in) and grants the app login. `suspend` is `active → suspended`;
`resume` is `suspended|archived → active`; `archive` is `active|suspended → archived`. Transitions
from `provisioning` are refused. `archive` disposes of nothing: the database, schemas, data and
audit chains stay, and `resume` reactivates the tenant; there is no delete command.

`AppState::tenant` and `authorize_admin` enforce `active`: suspended is `403
MONACA_TENANT_SUSPENDED`, archived is `403 MONACA_TENANT_ARCHIVED`, provisioning stays `404`. A
management token minted before suspension is refused while the tenant is suspended. Step 67 of
the walk-through creates `life-<id>`, mints a management token, completes a public-client password
sign-in, dry-runs suspend, suspends (both the token and token issuance answer 403), resumes, archives
(403 and database retained), and resumes again; it passed 13 checks locally and in CI.

### Verification

`cargo test -p monaca-store -p monaca-server`, `bun run typecheck`, the local walk-through
(step 67 passed; the other local failures were environment-only: the scratch server did not set
the CAPTCHA/social mocks or the per-IP limit), and the CI e2e job (walk-through, KEK drill and
ops acceptance). CI run numbers are reported with the batch summary.

## Batch J — delivery channels, SMTP and multilingual copy

### What was actually there before the batch

The outbox was email-only and HTTP-only: `tenant.email_connector` held one `http` route, the
mailer posted JSON with an optional bearer and gave up after five attempts. Copy was nine English
strings in Rust plus a per-tenant override row; there was no locale dimension, no invitation mail
and no SMS. The only locale was `sign_in_experience.language`, used for hosted-page copy. The 60 s
verification cooldown lived in `verification_codes.created_at`, not in the shared
`tenant.rate_limit_counters`. This differs from the audit's assumption that a channel abstraction
already existed: the batch creates it rather than extending one.

### The shared layer and the transports

`tenant_50` renames `email_connector` to `delivery_connector` and keys it by channel (`email` /
`sms`), with `(email: http|smtp, sms: http|twilio)` enforced by a check. `control_4` renames the
control index to `tenant_delivery_connectors`; the mailer visits a tenant once and delivers each
configured channel. Email keeps the existing JSON `http` payload and gains SMTP; SMS gets a JSON
`http` gateway and a Twilio-shaped `twilio` transport (form body, basic `sid:token`,
`/2010-04-01/Accounts/<sid>/Messages.json`). SMTP supports `smtps://` (implicit TLS),
`smtp+starttls://` (STARTTLS required) and `smtp://` only on loopback. Both TLS paths use the
default rustls verification; there is no certificate-skip switch and no plaintext non-loopback
relay. Credentials are sealed with the existing tenant-DEK mechanism.

The shared parts are deliberate: one outbox, one claim path, one backoff schedule, one metric
family, and one per-address cooldown in `tenant.rate_limit_counters` (`verification|email|…` and
`sms|verification|…`). The cooldown is now visible to every server instance instead of being a
per-request check on the latest code row. `outbox_claim` increments `attempts` and schedules
`next_attempt_at` at 5/15/45/135 s (capped at 300 s); after five attempts the row is abandoned.
Metrics add `monaca_delivery_sent_total`, `monaca_delivery_failed_total`,
`monaca_delivery_retries_total` (by channel) and `monaca_template_missing_total` (by purpose and
locale).

SMS verification is fail-closed: `POST /t/{tenant}/verification/sms` answers
`503 MONACA_SMS_NOT_CONFIGURED` before minting a code when no enabled SMS route exists. With a
route it writes the same single-use `verification_codes` row (purpose `sms_verification`), queues
topic `sms.verification`, and `POST …/verify` distinguishes wrong/unknown (`401
MONACA_INVALID_VERIFICATION_CODE`), expired (`401 MONACA_VERIFICATION_CODE_EXPIRED`) and
exhausted (`429`).

### Multilingual copy

Built-in copy now lives in `crates/monaca-store/templates/{en,zh-cn}.json` and is seeded into
`message_templates` by `apply_tenant`; tenant edits live in `message_template_overrides` keyed by
`(purpose, locale)`. Every send resolves user locale → tenant default → `en`, taking an override
before the built-in row at each step. A purpose missing at every level fails `500
MONACA_TEMPLATE_MISSING` naming the purpose and requested locale; there is no English placeholder
and no empty body. Eleven purposes have both languages, including `invitation` and
`sms_verification`; the legacy `/v1/email-templates` surface keeps its nine-purpose English view,
and `/v1/message-templates` exposes the locale-aware list, override writes, built-in removal
(`?builtin=true`) and restore. Accounts store an optional `locale` (set at sign-up or
`PATCH /t/{tenant}/account`); the invitation body and the SMS request accept one too.

### Verification

Steps 68–70 were added to the walk-through and run against local captures:
`scripts/sms-capture.ts` receives the Twilio form and `scripts/smtp-capture.ts` receives the
raw SMTP message. The run is **72 steps** (69 before the batch, plus three) with the same two
gateway-only skips (4/4b); the new steps pass 8, 6 and 6 checks. The generated OpenAPI document is
now 116 paths / 161 operations, and the five new audit actions have their own event schemas. CI
numbers are reported with the batch summary.

The missing-template negative control returns, verbatim:

    status 500
    {"type":"https://monaca.dev/errors/template_missing","title":"Message template missing",
     "status":500,"detail":"template `sign_up` is missing for locale `en` (tried: en)",
     "monaca_error_code":"MONACA_TEMPLATE_MISSING"}

Known limits: the offline providers prove the wire shape, not a real Twilio/SMTP account; SMTP
TLS is implemented with rustls/webpki but no live TLS relay was exercised in CI; SMS is a
verification channel, not a sign-in identifier (accounts still identify by email/username).

## Batch K — operator disposal and real session revocation

### What was actually there before the batch

The audit marked account suspension and session management as done, and the endpoints existed —
but their effect stopped at the database row. `authorize_admin` verified the signature, `jti` and
`monaca:admin`, then loaded the account only to check `is_tenant_admin`; a `disabled` operator's
access token kept working on `/v1` until `exp`. `userinfo` checked the account state but not the
session. `DELETE /v1/accounts/{id}/sessions/{session}` only set `sessions.revoked_at`: the
refresh token had no link to its session, so the kicked browser could rotate a new access token.
There was no administrative delete at all; the self-service mail-code flow was the only path.
Step 23 asserted the cookie and refresh failures but never tried the already-issued access token.

### Session binding

`tenant_51` adds `refresh_tokens.session_id` (nullable, so rows issued before the migration keep
their normal expiry) and a partial index on live rows. Authorization-code and refresh exchanges
pass the session through `issue_refresh`, so every refresh token remembers the browser that
created it. `AccessTokenClaims` gains an optional `sid` claim, absent on client-credentials and
agent tokens.

Three verifiers now consult it:

* `/v1` — `authorize_admin` loads the account before the scope check, refuses a non-`active`
  account and a revoked/expired `sid` session with `401 MONACA_UNAUTHORIZED`;
* `userinfo` — the same account check it already had, plus the session check, as
  `401 invalid_token`;
* introspection — a dead account or session answers `active:false` for both access and refresh
  tokens.

The refresh exchange also re-checks the session, so a rotation racing a kick cannot mint. Suspension
continues to revoke every session and refresh token; reactivation restores new sign-ins but the
withdrawn tokens stay dead because their session rows remain revoked.

### Administrative delete

`DELETE /v1/accounts/{id}` has two deliberate steps. `?dry_run=true` reports the live session and
refresh-token counts and the exact confirmation string; a real call requires
`?confirm=<the account's email>`, and a missing or mismatched value is
`400 MONACA_CONFIRMATION_REQUIRED`. Self-deletion and deleting the last active tenant
administrator are refused. The confirmed call reuses the self-service store path: disable, revoke
sessions and refresh tokens, drop the account's grants, agents and memberships per org, then delete
the tenant row; audit rows are never removed, and `account.deleted` is appended with
`self_service:false`, the operator's actor chain and the revocation counts. Both session handlers
now revoke the matching refresh tokens too, so a kick ends renewal, and `DELETE …/sessions` reports
`{"revoked":n,"refresh_revoked":n}`.

### Verification

Step 23 gained three checks: the pre-suspension access token is `401 MONACA_UNAUTHORIZED` on `/v1`
and `401 invalid_token` on `userinfo`, and it stays refused after reactivation (12 checks total).
Step 71 covers disposal (9 checks: dry-run counts, account kept, missing and mismatched
confirmation, delete counts, `404`, dead access token, dead refresh token, audit still present).
Step 72 covers kick-out (12 checks: two visible sessions, one `204` kick, exactly one browser
dead, the other alive, both introspection answers, renewal refusal, revoke-all counts, both
browsers dead, empty list). The run is **74 steps** (72 before the batch, plus two) with the same
two gateway-only skips (4/4b). The OpenAPI document keeps 116 paths and gains one operation
(162 total); `schema.gen.ts` is regenerated. CI numbers are reported with the batch summary.

Known limits: the per-request account/session lookups mean `/v1`, `userinfo` and introspection now
read the tenant database on every call (they already did for jti/account checks); no cache is
introduced. Multi-instance behaviour is database-backed, so a kick applies to every instance
immediately, but it was exercised on one server plus the two-process rate-limit steps, not on a
separate multi-instance deployment. Tenant-chain audit remains readable only through
`/internal/audit`; a management-API audit reader is still a gap.

## Batch L — operator audit, issued scopes and the liveness read

### Tenant audit is readable from the management API

`GET /v1/audit` reads the tenant chain, which previously had no reader outside
`/internal/audit`: `account.suspended`/`account.deleted`, message-template overrides, connector
writes and the sign-in/experience switches were invisible to an operator. The filters are
`action` (exact), `action_prefix` (anchored and escape-safe: `_` and `%` are data, not LIKE
wildcards), `actor` (any typed id in the chain, matched with `jsonb_path_ops` containment),
`subject` (the canonical `subject.id`), `from`/`to` (RFC 3339, `from` inclusive and `to`
exclusive) and the `before` sequence cursor. A page is clamped to **200 rows** and the response
states the effective `limit` and the filtered `total`, so a client can never ask for the whole
table and still learns how much it has to page through. The org list now returns the same
envelope (`items`, `next`, `limit`, `total`, `head`). `tenant_52` adds the subject and actor
indexes; the action and time indexes already existed.

A read appends no event: both handlers only select, and the acceptance step compares `head.seq`
and `total` across consecutive reads. Non-admins are refused by the same `authorize_admin`
path as every other `/v1` call, with `403 MONACA_INSUFFICIENT_SCOPE`.

### `monaca:admin` is dropped at issuance

The contract said a non-admin's requested `monaca:admin` was silently dropped, but the code
issued it and relied on `/v1` to refuse. The design intent is the contract's: a token should not
carry a capability its subject cannot exercise, and RFC 6749 §3.3 explicitly allows the server
to narrow the granted scope. Authorization-code and refresh exchanges now filter
`monaca:admin` out unless `is_tenant_admin` is true; the refresh path re-evaluates the flag on
every rotation, so a demoted administrator does not get the scope back. `/v1` still re-checks
the flag on every request, because a token minted before a demotion keeps the scope until it is
rotated. Impact: a non-admin token that asks for `monaca:admin` now reports the narrower scope
and gets `403` for the missing scope; the automation client is unchanged (its scopes come from
its registration); no schema or error-code change was needed, and the OpenAPI document was
regenerated unchanged.

### The liveness read

Before this batch, a user token on `/v1` paid for an account row, a session existence check and
the revoked-`jti` lookup as separate round-trips; `userinfo` paid for the account and session
rows; introspection paid for `jti`, account and session. `account_liveness` now answers all of
it in one primary-key statement: the account columns `userinfo` renders plus
`session_live = ($sid IS NULL OR EXISTS live session)` and
`token_revoked = ($jti IS NOT NULL AND EXISTS revoked jti)`. `/v1`, `userinfo` and introspection
call it once; automation tokens (no account row) keep the narrow `jti` lookup.

The measurement is the same `smoke` profile on the same machine, before and after the change.
Before (one run), request paths at concurrency 1:

| scenario | p50 ms | p95 ms | p99 ms | queries/request |
|---|---|---|---|---|
| management (automation) | 4.26 | 5.92 | 6.40 | 7 |
| management-user (account+sid) | 5.01 | 6.71 | 7.29 | 8 |
| userinfo | 3.25 | 4.71 | 5.46 | 6 |
| introspect | 37.99 | 42.76 | 45.98 | 6 |

After (two runs; the first showed a noisy `userinfo`, the second is quoted and the range is in
the report):

| scenario | p50 ms | p95 ms | p99 ms | queries/request |
|---|---|---|---|---|
| management (automation) | 3.14–4.43 | 5.05–6.91 | 5.81–8.32 | 7 |
| management-user | 2.83–2.92 | 4.57–4.95 | 5.54–6.04 | 6 |
| userinfo | 2.54–3.37 | 4.14–5.09 | 4.39–6.78 | 5 |
| introspect | 35.22–36.15 | 39.62–41.79 | 41.12–43.15 | 4 |

The pool/app-role pass shows the same direction: `management-user` p99 9.31 vs 6.35 ms
(-31.7%) and `userinfo` p99 7.41 vs 5.93 ms (-20.0%) on the second after run. Query counts
drop by two for `management-user` and introspection and by one for `userinfo`; the smaller
latency gain on introspection is because its p95 is dominated by client-secret hashing, not by
the three lookups.

No cache, TTL or eventual-consistency window was introduced. Every revocation question is
answered by the same row the write committed, so the delay after a session kick or a disable is
**zero**: the next request that starts after the transaction commits observes it, on any
instance. Step 74 probes `userinfo`, renewal and introspection immediately after the write with
no sleep. A cross-instance deployment was not exercised beyond the existing two-process
rate-limit steps; the bound is a database-visibility argument, not a load-test result.

### Verification

Steps 73 and 74 were added; the run is **76 steps** (74 before the batch, plus two) with the
same two gateway-only skips (4/4b). Step 73 passes 14 checks, step 74 passes 10. The OpenAPI
document is 117 paths / 163 operations; `schema.gen.ts` is regenerated. CI numbers are reported
with the batch summary.

Known limits: the audit `total` is a second `count(*)` over the filtered set; it is indexed for
the filters but still linear in the matching rows. `action_prefix` is anchored only (no
substring search). The liveness row includes the account's profile columns because `userinfo`
renders them; a narrower `/v1`-only query would be possible if `userinfo` ever stopped reading
the row. Bench numbers come from the embedded PostgreSQL fixture, not a production-sized audit
table.

## Batch M — real multi-instance acceptance and tenant usage

### Three processes, one database, a real dispatcher

`scripts/multi-instance.ts` provisions a dedicated tenant with `tenant create`, then starts three
separate `monaca-server serve` OS processes on ports 8083/8084/8085 (the test prints their pids),
all given the same control/admin databases and the same `MONACA_PUBLIC_BASE_URL`; only the ports,
processes and per-process connection pools are distinct. Every assertion goes through a round-robin
dispatcher that alternates requests across the three bases; the concurrency cases fire
`Promise.all` bursts, not a serial loop. The stage runs in CI between the walk-through and the KEK
drill and takes about two minutes.

Measured on the local debug build:

* **a — revocation.** A disable on one instance made the next `userinfo` on the other two answer
  `401/401` with no sleep; a renewal on the last one was `400 invalid_grant`. A session kick
  answered `204` and the next `userinfo` on all three instances was `401/401/401`; the next renewal
  was `400`.
* **b — rate limit.** The configured token limit was 10; the immediate burst right after
  `PATCH /v1/rate-limits` passed **28/30**, because the configuration is cached per process for
  5 seconds and only the writing instance invalidates its copy. After the write reset the shared
  counters and one request per instance loaded the new configuration, the same 30-request burst
  passed **10** and answered `429` for the other 20, each with `Retry-After`. This proves the
  counter is one shared row, not N per-instance counters; the finding is the documented
  configuration-cache window, not a counter bug.
* **c — audit sequence.** 300 concurrent account creations (30 at a time, round-robin) all
  answered `201`; the tenant chain added exactly 300 rows with 300 distinct sequence numbers,
  range 7..306, no gap and no duplicate.
* **d — cold pool.** A cold burst of `3 × 4 × 2 = 24` management requests on freshly started
  instances sampled `pg_stat_activity` by per-instance `application_name`: peaks were
  `{"mnode-pool-0":4,"mnode-pool-1":4,"mnode-pool-2":4}`, total 12, exactly the bound
  `N × pool_size`; no instance exceeded 4.
* **e — bench.** Same management and userinfo scenarios, 400 measured requests at concurrency 16,
  warm-up 20, single process vs three:

| scenario | single p95 / p99 | three p95 / p99 | single rps | three rps |
|---|---|---|---|---|
| management | 466.8 / 589.8 ms | 141.7 / 219.9 ms | 104.1 | 200.1 |
| userinfo | 100.6 / 115.0 ms | 110.2 / 134.6 ms | 234.2 | 262.7 |

The multi-instance management case is faster because three pools serve three workers; `userinfo`
p95/p99 is 9.6%/17% **worse** while throughput is 12% higher on this machine. The raw numbers are
reported rather than smoothed away. These are local debug-build figures; CI prints the same table
for the release binary.

### Usage and the account quota

`tenant_53` adds `usage_counters` (one row: `accounts_used`, `max_accounts`, `updated_at`) and
`usage_daily` (`(day, account_id) → logins`). Every account creation increments the counter in the
same transaction as the insert, and every delete decrements it; the migration backfills the counter
once. `GET /v1/usage` reads both in one transaction:

```json
{"users":{"total":251,"quota":null,"remaining":null,"enforcement":"reject"},
 "daily":{"date":"2026-11-05","active_accounts":43,"logins":77,"timezone":"UTC"},
 "updated_at":"…"}
```

`daily.active_accounts` is the number of rows for the current UTC day and `daily.logins` is their
sum; both are bounded by the day's primary-key range, not by the tenant's history. The multi-instance
stage compared the endpoint with direct SQL on the same tenant: `api=4 db=4` for the account
counter and `api active/logins=3/3 db=3/3` for the day.

**Quota semantics: reject.** A creation past `max_accounts` is `403 MONACA_QUOTA_EXCEEDED`, not a
warning. A warning cannot stop the tenant database from growing, and the enforcement path is the
same store method for the admin route, self-service sign-up and social/SSO JIT, so one rule covers
every entrance. The counter update is one row-level `UPDATE … WHERE accounts_used < max_accounts
RETURNING`, which serializes concurrent creations across instances; the default is `null`
(unlimited), and lowering the cap below the current total only blocks new creations.

### Verification

Step 75 was added to the walk-through (77 steps now, with the same two gateway-only skips), and the
multi-instance stage runs as a separate CI step. The OpenAPI document is 118 paths / 165 operations;
`schema.gen.ts` and the event schemas (including `usage.quota_changed`) are regenerated. CI numbers
are reported with the batch summary.

Known limits: the multi-instance test uses one host and an in-process round-robin dispatcher, not a
separate load balancer or separate machines. The 5-second rate-limit **configuration** cache is a
real propagation window and was measured (28/30 immediate), but it is not a revocation window: the
counters and revocation checks are shared rows read per request. Bench figures come from the local
debug build; the CI release numbers are in the run log.

## Role model — management tiers

Tenant roles already existed as named scope sets; what was missing was a management meaning. Three
permissions now are the tiers: `management:read` opens every `GET` on `/v1`, `management:write`
adds ordinary mutations, and `monaca:admin` adds role administration itself (a write-tier caller
cannot mint a role that grants `monaca:admin`, so it cannot escalate). The tenant-admin flag stays
as the bootstrap owner override; roles are additive delegation.

The tier is computed by `account_liveness` in the same primary-key statement that already answers
account state, session liveness and token revocation: a subquery over `account_roles` →
`roles.permissions` with a three-way `max(CASE …)`, so an ordinary `/v1` request pays no extra
round trip. Because it is re-read per request, assigning or removing a role changes the next call;
the test proves demotion with a token that still carries `monaca:admin`.

Issuance matches the same rule: `monaca:admin` survives only for the tenant-admin flag or a role
that names it. A read or write role can call `/v1` with a token that never carried
`monaca:admin`, because the role row, not the token scope, is the authority for a user token.
`PATCH /v1/roles/{role}` changes name, description or permissions; `role.updated`,
`role.assigned` and `role.unassigned` join the audit action list (74 actions, 74 event schemas).

Migration `tenant_54` adds `roles.updated_at` and backfills it for existing rows. Step 76 covers
the tiers, the immediate promotion/demotion, issuance, the three audit events and the validation
errors (29 checks locally). The contract's §6.2, §7.3, §8.1 and §12 were updated with the code;
the OpenAPI document is 118 paths / 166 operations and `schema.gen.ts` is regenerated.

Known limits: `is_tenant_admin` is still a boolean set only by bootstrap/CLI, so a tenant owner
cannot be demoted through the API; roles delegate but do not replace that flag. Read-tier accounts
can list every role and its permissions (they can read all of `/v1`), and there is no per-endpoint
finer permission than the three tiers.

## Admin console — the minimum an operator needs

The console already had a mock-backed shell and a real BFF client; the gap was the default and the
missing operational surfaces. `VITE_USE_MOCKS` now defaults to **false**, so an unset environment
shows real data or a signed-out page, never a fixture. `VITE_USE_MOCKS=true` remains the explicit
UI-development mode.

Added to the console against existing `/v1` endpoints: account deletion with the dry-run counts
and the typed-email confirmation; usage and the account cap; email/SMS delivery connectors with a
write-only secret; multilingual message templates with placeholder validation, reset and restore.
Tenant lifecycle needed two new endpoints: `GET /v1/tenant` and `PATCH /v1/tenant`, the latter
accepting only active → archived and archived → active. Suspension stays a platform CLI action
because the API would otherwise be unable to reverse it. Both transitions write
`tenant.archived`/`tenant.reactivated` on the tenant chain.

The BFF calls the new `GET /v1/me` at sign-in and stores the account's roles and management tier;
the console hides write controls below `write` and role administration below `full`. A read or
write role can read the console without a `monaca:admin` scope because the role row is the
authority. The gateway falls back to `none` when `/v1/me` fails, which can only understate access;
the server remains the enforcement point.

`is_tenant_admin` stays CLI-only to demote. The new `tenant demote-admin --slug --email` command
is the sole off-switch; `deploy/README.md` carries the dry-run/verify checklist, and no `/v1`
endpoint clears the flag.

Verification: step 77 covers `/v1/me` following a role change on the same token, the active
`/v1/tenant` record, `/v1/tenant` refusing suspension, archive/reactivate, the archived `/v1/me`
403, and both audit events (12 checks locally). The walk-through is 79 steps now (the same two
gateway-only skips); the OpenAPI document is 120 paths / 169 operations and `schema.gen.ts` is
regenerated. The console's typecheck, tests and production build pass locally.

Known limits: the console's audit page reads the **organization** chain; the tenant chain is
available at `GET /v1/audit` but has no console view yet. The read-only guard is applied to the
pages this batch touched (users, tenant settings, roles, delivery, message templates); the other
pages still render their buttons and rely on the server's 403. The BFF caches the tier at sign-in,
so a role grant or removal is reflected in the UI after the next sign-in even though the API
enforces it immediately.

## SAML 2.0 federation

The enterprise SSO path already federated OIDC; SAML was the missing half. The connector is now a
tenant-level IdP metadata document plus email domains, the same routing key the OIDC connectors use
(and the store refuses a slug or domain that either protocol already owns). `risaml 0.7.0`
(pure Rust, `crypto-rustcrypto`) is the parser and XML-DSig verifier; `quick-xml` runs one
pre-scan before it.

Three properties are enforced structurally rather than by convention:

* **One signed node is the one consumed.** The pre-scan rejects any DTD (so no entity can be
  declared), any non-predefined entity reference, any `EncryptedAssertion`, and anything other
  than exactly one `Assertion` that is a direct child of `Response`. `risaml` verifies the
  signature against the metadata's pinned certificates, requires the **Assertion itself** to be
  signed (`WantAssertionsSigned=true` is advertised in the SP metadata), validates audience,
  destination and recipient, and returns only content covered by a verified reference. Every
  business field is read from that `SsoSession`; nothing looks an assertion up by ID in a second
  parse.
* **Replay is a database claim.** `RelayState` is the primary key of `saml_states` and is claimed
  with `UPDATE … WHERE consumed_at IS NULL AND expires_at > now()`; the row also carries the
  AuthnRequest ID the response's `InResponseTo` must echo. The assertion ID is claimed in
  `saml_assertions` with the same conditional UPDATE, so a replayed assertion finds no claimable
  row. Both tables cascade with the connector.
* **Time is narrow.** `NotBefore` / `NotOnOrAfter` are widened by exactly two minutes — the
  library applies the drift additively, so the lower bound gets `-120 s` and the upper `+120 s`.
  An assertion without an upper bound is refused, because it could never be recorded as spent.

The SP does not sign AuthnRequests, which is a deliberate interoperability trade-off. It is not
silent: creation refuses metadata with `WantAuthnRequestsSigned=true` and names the flag in the
400, so an IdP that requires signed requests fails at configuration, not on the first sign-in.
Metadata with no HTTP-Redirect SSO endpoint and no signing certificate is refused for the same
reason.

IdP-initiated responses have no entry point. A Monaca session is bound to an interaction and a
client redirect, neither of which an unsolicited POST can name; accepting one would be a second,
looser path into the completion code. The ACS refuses a missing `RelayState` and a response with
no `InResponseTo` before touching any state.

The email attribute (default `email`) must resolve to an address at a connector-owned domain;
missing is `403 MONACA_SSO_EMAIL_UNVERIFIED` and a foreign domain is `403
MONACA_SSO_DOMAIN_MISMATCH`. JIT account creation and the org join reuse the OIDC path. The
optional role attribute is applied additively, and a role whose permissions include
`monaca:admin` is deliberately skipped: an IdP assertion must not be able to hand out the tenant's
highest privilege on its own.

`tenant demote-admin` now writes `account.tenant_admin_demoted` on the tenant chain (actor: the
tenant, since the command runs on the owner connection; subject: the account) and `--dry-run`
writes nothing. It is the only action that removes the owner override, so its absence from the
chain was the gap this closes; step 67 pins both the write and the no-write (17 checks).

Verification: seven Rust unit tests cover the pre-scan (single direct assertion, two assertions,
assertion under `Extensions`, `EncryptedAssertion`, DTD, missing `InResponseTo`) and a full
signed round-trip against a real risaml IdP, including `InResponseTo`, audience and a recorded
upper bound. Step 78 covers the HTTP surface: creation gates, cross-protocol domain conflict,
SP metadata, the unsigned redirect, missing RelayState, IdP-initiated refusal, non-base64 input,
two assertions, DTD, unsigned assertion, single-use RelayState, the audit entry and delete
(18 checks locally). Migration `tenant_55` adds the three tables; the OpenAPI document is
124 paths / 174 operations, `schema.gen.ts` is regenerated, and the event schema directory is
77 actions.

Known limits: IdP-initiated SSO is not implemented; SAML Single Logout (HTTP-Redirect and HTTP-POST
`LogoutRequest` plus SP-initiated `GET …/logout`) is implemented (see `crates/monaca-server/src/saml.rs`
and acceptance step 80); encrypted assertions are refused because the SP holds no decryption key; role
mapping is additive (it never removes a role the assertion does not name); and metadata is trusted as
the administrator pasted it, so metadata signing is not verified.

## Batch O — universal access

- **DCR (R1-01)**: `POST /t/{tenant}/oauth2/register` implements RFC 7591 metadata validation,
  public/confidential clients, one-time secrets, audit, the tenant-level
  `dcr_require_initial_access_token` switch and `usage_counters.max_clients` quota enforcement.
- **Device authorization (R1-02)**: `POST /t/{tenant}/oauth2/device_authorization` plus
  `/device/verify` (and its `/oauth2/device/verify` alias) implement RFC 8628's user-code flow;
  the token endpoint returns `authorization_pending`, `slow_down`, `access_denied` and
  `expired_token`, and redemption is single-use and client-bound.
- Discovery advertises `registration_endpoint`, `device_authorization_endpoint` and the
  device-code grant; migrations `tenant_60` and `tenant_61` add the policy/quota and device tables.
- **API keys (R5-04)**: `POST /v1/api-keys` mints a `mon_<id>_<secret>` credential against an
  `akey_<id>` resource, `POST /v1/api-keys/{key}/rotate` replaces the secret while keeping the id,
  name, scopes and audit history, and `DELETE` revokes immediately — the lookup is a primary-key
  read per request, so there is no token cache to outlive a revoke. The secret is stored only as a
  SHA-256 digest, so a lost key is rotated rather than recovered. A key is a **ceiling, not a
  grant**: its `access` (`read` < `write` < `full`) and `scopes` are compared against the owning
  account's live roles on every request and the weaker wins, so narrowing a role narrows every key
  that account holds without touching the keys. A tenant-owned key (`account_id: null`, minted by
  an automation client) stands on its own tier, which cannot exceed the client credential that
  created it. The credential carries no tenant, so `X-Monaca-Tenant` names one when the deployment
  has several; without it the key id itself locates the row.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e; the
  `e2e-suite` F16/F17 tiers 1–2 pass against the HK deployment (20/20), and F22 (API keys) passes
  11/11.
- **Response schemas (R8-09, in progress)**: the API key and resource families now carry response
  schemas, and `routes::tests::the_documented_response_schema_coverage_never_regresses` pins the
  ratio as a floor — a new operation without a schema lowers it and fails the test, while filling
  one in only raises it. Coverage is 45/202 operations; the remaining gap is the `/v1` CRUD surface
  that still answers `Json<Value>`.
- **Developer docs (O5)**: `docs/README.md` indexes the set, and `docs/quickstart-node.md` /
  `docs/quickstart-vue.md` walk from client registration to a verified ID token, including the API
  key path and the reason a browser token stays out of `localStorage`.

## Batch P — domestic enterprise access

- **Phone as a sign-in identifier (R2-02)**: ADR-0005 overturns ADR-0003 §1. A phone number is a
  first-class identifier in `account_identifiers` (`kind='phone'`, E.164), written only after an
  SMS code was redeemed for that exact number, so there is no unverified state. `phone_sign_in_enabled`
  and `phone` in `sign_up_identifiers` are separate switches: the first signs in an existing
  account, the second creates one. A phone-first account is addressed by the reserved placeholder
  `{e164}@phone.invalid`, which keeps the "one unique addressing key" invariant without a nullable
  primary email. A phone sign-in never merges accounts by a matching email — binding is
  `POST …/account/phone/verify` under a session, and it answers `409` when the number already
  reaches another account. `id_token` and `userinfo` carry `phone_number` and
  `phone_number_verified`; discovery advertises both (and the `phone` scope) only when the tenant
  enables phone sign-in.
- Migration `tenant_64` re-adds the kind, the verified-not-null check, the one-phone-per-account
  index, `phone_sign_in_enabled`, the widened `sign_up_identifiers` check and the `phone_sign_in`
  verification purpose.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e; the
  `e2e-suite` F36 tiers 1–2 run **10/10** against a `MONACA_ENV=ci` instance on the HK host.

- **China delivery providers (R9-01)**: `aliyun_sms`, `aliyun_dm`, `tencent_sms` and `tencent_ses`
  join `http`/`smtp`/`twilio`. Aliyun requests carry an `ACS3-HMAC-SHA256` `Authorization` over a
  canonical request of method, path, sorted query, canonical headers, signed-header list and body
  hash. Tencent requests carry a `TC3-HMAC-SHA256` signature over a date- and service-scoped
  derived key, so a captured signature cannot be replayed on another day or against another
  service. Both are computed in-process; the workspace keeps one HTTP client and one retry path.
- Each provider is bound to the channel it can deliver on, and each pins its documented host in
  production exactly like `twilio`. The credential shape is checked before the secret is sealed,
  so a malformed credential is a `400` at configuration time rather than a delivery failure later.
- Migration `tenant_63` widens the `provider` CHECK constraint per channel.
- The outbox sender's poll interval is now `MONACA_MAILER_POLL_SECS` in dev/CI (production stays
  at 5 s), so acceptance does not have to wait a full production interval for each delivery.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e; the
  `e2e-suite` F35 tiers 1–2 pass 10/10 against a `MONACA_ENV=ci` instance on the HK host.

- **China social providers (R2-03)**: `wechat_qr`, `wechat_mp`, `feishu`, `wecom` and `dingtalk`
  join `github`/`google`/`generic` as built-in mappings. Each carries its own authorize
  parameter (`appid` vs `client_id`), token shape (query string, JSON body, or a two-step corp
  token), and userinfo document. None supports PKCE, so none mints a verifier.
- WeChat asserts no address at all. A WeChat account is keyed on the RFC 2606 reserved
  placeholder `{subject}@{provider}.invalid`, which can never be registered or delivered to, so
  a WeChat sign-in can never attach to an existing account by email. Feishu, WeCom and DingTalk
  assert an address and it is treated as provider-verified.
- A WeCom external contact carries no employee id and is refused rather than mapped onto an
  unrelated account.
- Migration `tenant_62` widens the `provider` CHECK constraint.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e; the
  `e2e-suite` F34 tiers 1–2 pass 10/10 against a `MONACA_ENV=ci` instance on the HK host
  (the mock-driven provider tests require the dev/CI provider base override, which production
  deliberately ignores).

## Batch S — developer experience

- **Tenant branding and the custom-CSS boundary (R8-05)**: the branding row and the hosted page's
  rendering of it already existed (colour → four CSS variables, light and dark logos, favicon, legal
  and contact links). What did not exist was the boundary the requirement asks for:
  `validate_custom_css` checked **only the length**, so a tenant could write `@import` or `url(...)`
  into the sign-in page.

  That is not a cosmetic gap. The hosted page's own URL carries an interaction id, and on a callback
  it carries a code; a `url()` in the tenant's CSS makes every visitor's browser send that URL to a
  host the tenant names. The page writes the value with `textContent`, so markup cannot break out —
  that boundary held and still holds — but `textContent` does nothing about a stylesheet that
  fetches.

  The validator now refuses `@import`, `url(`, `@font-face`, `expression(`, `javascript:`,
  `-moz-binding`, `behavior:` and `</style`, case-insensitively, and reports the offending line with
  a bounded excerpt so an operator can find it in a 20 kB minified sheet. The rule is stated as what
  the feature is: a styling override, not a stylesheet.

  Two smaller defects fell out of making the e2e suite exercise this end to end. `POST /v1/clients`
  accepted no `custom_css` at all — the body type had no such field and `insert_client` had no such
  column in its `INSERT`, so a client created **for** its styling silently had none. And a
  dynamically registered client is now explicitly given no CSS: RFC 7591 registration is open to
  anyone the tenant admits, and the CSS appears on the *tenant's* page, so letting an anonymous
  registrant restyle it is an attack on every user rather than a preference of the registrant.

- **A built-in Simplified Chinese dictionary (R8-06)**: the page shipped English only, and Chinese
  came from whatever phrases a tenant had typed. `spec/i18n/en.json` and `spec/i18n/zh-CN.json` now
  hold 303 keys each; the server embeds them with `include_str!` and the public copy endpoint layers
  tenant overrides **on top of** the built-in table rather than replacing it, so a tenant who
  translated three phrases sees those three replaced and the other 300 intact instead of a page with
  300 holes.

  The dictionaries live in `spec/` rather than in either consumer because there are two: the Rust
  server cannot import the page's typed object, and the page needs literal keys for `MessageKey` to
  be an exhaustive union. Neither can be derived from the other, so `bun scripts/i18n-check.ts`
  proves they still agree and `web.yml` runs it — a string edited on one side only would otherwise
  ship as English text inside a Chinese page, which reads like a bug rather than a fallback. Rust
  unit tests assert the two tables cover the same keys, that no value is empty or echoes its own
  key, that placeholders survive translation, and that the Chinese table is actually Chinese (a
  copy-pasted English table would pass every other check).

  One real negotiation defect surfaced: browsers send `zh-CN`, `zh-Hans-CN` or plain `zh`, and none
  of the generic rules reached a configured `zh-cn` — `zh-hans-cn` does not *start with* `zh-cn`,
  and `zh` is shorter than it rather than longer. A Chinese browser was being sent to the English
  page, which is exactly the failure negotiation exists to prevent. The fix is a script-equivalence
  rule rather than a general "strip subtags" one: `zh-hant` keeps its own table and is never
  answered by `zh-cn`; a bare `zh` takes `zh-cn` when it exists and `zh-hant` otherwise, because
  returning nothing would leave that browser with English.

  Note that preference order is the header's, not the configured table's: `en-US,en;q=0.9,zh-CN;q=0.8`
  correctly resolves to `en`. A test asserting otherwise was wrong, not the code.

- **Framework adapters (R8-02)**: `@monaca/node` is an OIDC relying party for any runtime that
  speaks `Request`/`Response` — Node 20+, Bun, Deno, and the frameworks on them (Hono, Next.js route
  handlers, Remix loaders). The integration is one constructor and one handler:
  `export const GET = auth.handler`. `@monaca/vue` is the browser half: `useMonacaAuth` and
  `createAuthGuard`, for the applications that cannot hold a secret.

  The design choice that shaped both: **one adapter, not one per framework**. A Hono package, a
  Next package and a Remix package would each grow their own cookie and verification quirks, and the
  quirk that matters — whether the id token was actually verified — is the one nobody notices until
  it is wrong. The Fetch API is the seam every runtime already shares.

  What the adapter refuses, each because the alternative is a real attack:

  - The id token is **verified**, never decoded: signature against the tenant JWKS, `iss` exact,
    `aud` equal to this client, `exp` in the future, and `nonce` equal to this flow's. `algorithms`
    is pinned to ES256 — unpinned, a token claiming `alg: none` or an HMAC algorithm keyed with the
    public key would verify, which is the classic JWS confusion attack.
  - The session cookie is AES-GCM **sealed**, not signed. A signed-but-readable cookie would put the
    access token in devtools, and `HttpOnly` does not stop that; it only stops scripts. Two keys are
    derived from the session secret with a domain label, so a flow cookie cannot be replayed as a
    session cookie. The derivation hashes rather than concatenates because AES-GCM accepts only
    16/24/32-byte keys, which the first implementation did not and failed at runtime.
  - `state` is compared with a timing-safe equality and the failure response echoes neither value.
    The flow cookie is cleared on **every** callback path including failures, so the same `state`
    cannot be presented twice.
  - `returnTo` is accepted only as a same-origin path. A leading `//`, a scheme, or a backslash is
    replaced with `/`: an unchecked `returnTo` echoed into a `Location` is an open redirect, which
    turns the sign-in domain into a phishing springboard.
  - The provider's discovery document is **not** used to locate endpoints — those are derived from
    the tenant slug, so a stale or compromised document cannot move the flow to another host. The
    document is read only to confirm the issuer, and that too can be switched off.
  - The browser half keeps the access token in a `shallowRef` and persists only the refresh token,
    in `sessionStorage`. The flow keys are consumed before the token exchange's first `await`, so a
    double-invoked callback (StrictMode, a retry) cannot exchange the same code twice.

  Errors are RFC 9457 problems matching the platform's own envelope, and the statuses distinguish
  causes an on-call engineer needs to tell apart: `400` for a bad callback, `401` for a refused
  exchange, `502` when the identity provider is unreachable and this application is fine.
  `requireSession` returns the `401` as a `Response` rather than throwing it, because a thrown value
  is invisible to a type checker and a caller that forgot to handle it would still compile.

  Verification: `web.yml` green (typecheck, test, build across every workspace package). 61 tests
  for the Node adapter run against a **real** fake identity provider — a Bun HTTP server with an
  ES256 key that verifies PKCE itself — rather than a stubbed `fetch`, because the adapter's whole
  job is the wire exchange and a stub would let a wrong content type or an unverified signature
  pass. 18 tests cover the browser half with a stubbed `sessionStorage` and `window`.

- **Webhook dead letters, replay and idempotency (R8-04)**: a delivery that exhausts its three
  attempts is now a **dead letter** with its payload retained, so `GET /v1/webhooks/{webhook}/dead-letters`
  is a work list and `POST /v1/webhooks/{webhook}/deliveries/{delivery}/replay` re-sends exactly
  what the endpoint missed rather than re-rendering from an audit row that may since have changed.
  Every attempt of one delivery carries the same `X-Monaca-Delivery-Id`, which is the delivery's own
  id and is repeated in the body as `idempotency_key`; that is what makes a retry and a replay safe
  for a receiver that deduplicates. A delivered event may also be replayed — that is how a receiver
  proves its deduplication works — while an in-flight delivery is refused because its own retries
  are already running. The replay claim is atomic (`replayed_at IS NULL` in the `UPDATE`), so a
  double click cannot send twice, and the delivery row is upserted on
  `(webhook_id, idempotency_key)` so a replay updates the existing row instead of minting a second.
- Migration `tenant_66` adds `payload`, `idempotency_key`, `dead_lettered_at`, `replayed_at` and
  `replay_of`, backfills the key for existing rows, and adds a partial index for the dead-letter
  listing.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e; the
  `e2e-suite` F31 tiers 1–2 cover the header on a first attempt, an auto-retry keeping it, a DLQ
  entry, a replay keeping it, and deduplication on the receiver side.

- **Synchronous hooks (R8-03)**: `POST/GET/PATCH/DELETE /v1/hooks` configure a hook at one of five
  flow points — `pre-sign-in`, `post-sign-in`, `pre-sign-up`, `post-sign-up`, `pre-token`. A hook is
  called *during* the flow and the flow waits: `pre-sign-in` can refuse a sign-in with
  `403 MONACA_HOOK_DENIED` and no session cookie, `pre-sign-up` refuses before an account row is
  written, and `pre-token` refuses before anything is signed. `post-*` hooks observe what already
  happened and can only stop the rest of the flow.
- Several hooks may share a point: they run sequentially in `created_at` order and the first deny
  stops the rest, so "compliance check first, then enrichment" is expressed by creation order rather
  than a priority column nobody would keep consistent.
- Three properties are schema-enforced rather than documented: `timeout_ms` is bounded to
  50–10000 ms (a hook that can hang is an outage), `fail_policy` is `fail_closed` by default so an
  unavailable check never becomes an open door, and an answer naming neither `allow` nor `decision`
  is **not** read as permission.
- Outbound calls carry `Authorization: Bearer <secret>`, `X-Monaca-Hook-Secret` and
  `X-Monaca-Signature: sha256=<hex HMAC>` — the bearer form because an ordinary endpoint already
  knows how to check it, the HMAC because a bearer token alone cannot prove the body was not altered.
- `pre-token` may also **enrich**: an allowing hook returns `id_token_claims` / `access_token_claims`
  (or a shared `claims`), which are merged into the tokens. A claim naming a registered one (`iss`,
  `sub`, `aud`, `exp`, `scope`, `cnf`, …) is dropped rather than overwritten — a hook may add, not
  rewrite what the token means.
- Every outcome is audited as `hook.allowed` / `hook.denied` with the hook as the subject, so "the
  check did not run" and "the check said yes" never look the same.
- Migration `tenant_67` creates `tenant.hooks`.
- Verification: `rust.yml` green on Linux/Windows builds, nextest, codegen and e2e. The `e2e-suite`
  F32 tier 1–2 passes **11/11** against a `MONACA_ENV=ci` instance on the HK host, covering all five
  hook points, the deny path, both failure policies, secret verification and claim enrichment.

  Four defects were found by that run and fixed rather than papered over, each with a comment at the
  site recording why the obvious alternative is wrong:

  - `hok_` was missing from `is_known_prefix`, so `HookId::parse` rejected the exact string
    `create_hook` had just returned — a caller could create a hook it could not delete. A
    round-trip test over every emitted typed id now guards this.
  - `RequestBuilder::timeout` bounded only the wait for a response, so a hook that slept 1200 ms
    outlived a 150 ms budget and `fail_open` never fired. The budget is now a `tokio::time::timeout`
    around the whole exchange.
  - Enabling a hook at a point left the previous one enabled, so two policies ran and the first
    deny won — the opposite of the operator's intent when they enable a replacement.
  - A `pre-token` hook left enabled by an earlier case made a later, unrelated case fail its
    signature check, because the mock's secret was scoped to the whole receiver rather than to the
    point the test declared it for.

- **wasm build of the core (R8-08, build and behaviour proven)**: `crates/monaca-wasm` is the same
  verification `monaca-napi` exposes, compiled for `wasm32-unknown-unknown`. It contains **no
  verification logic of its own** — it parses arguments, calls `monaca_core`, and serialises results.
  Anything decided there would be a second implementation of a security decision, and the two would
  drift, which is precisely what this requirement's acceptance ("identical to the napi build") is
  asking about.

  The build had four real blockers, and each one hid the next:

  1. **`getrandom` refuses to compile for wasm32-unknown-unknown** — there is no platform entropy
     source. `uuid` (via `monaca-types`) draws randomness, so the block arrives through a dependency
     that has nothing to do with verification. Fixed by naming the backend feature on every
     `getrandom` major in the graph: cargo unifies features per crate version, so the crate that
     actually needs the backend does not have to be the one that asks for it.
  2. **`uuid` then refuses on its own terms**, asking for `js`/`rng-getrandom`/`rng-rand` — same
     unification trick.
  3. **`Verifier::new` installs `SystemClock`**, and `SystemTime::now()` panics with `unreachable` on
     wasm. The verifier already takes an injected clock, so the fix is to inject one reading
     `Date.now()`. This is the one that would have been hardest to diagnose from a symptom: the module
     loaded, four checks passed, and then verification died inside the sandbox.
  4. **`wasm-bindgen --target nodejs` emits CommonJS**, while this repository is `type: module`, so
     Node read the generated `.js` as ESM and tripped on `exports`. A `package.json` in the output
     directory pins the dialect for that directory only.

  **Layering is what makes it testable.** `js-sys` and `web-sys` exist only for wasm32, so a crate
  that mixes them into its logic cannot be unit-tested without a wasm host. The pure layer sits above
  a `#[cfg(target_arch = "wasm32")] bindings` module: the host tests (9) run in `cargo test`, and the
  Node differential covers what only exists after a build.

  Verified in CI: host tests assert every `MONACA_TOKEN_*` code survives the wrapper unchanged and
  that an empty JWKS is a *refused configuration* rather than an empty set; then a real wasm32 build,
  `wasm-bindgen`, and a Node run that mints an actual ES256 token with `jose` and checks the claims,
  the sorted/de-duplicated `scope`, the absent `act`, and the contract codes for unknown kid, wrong
  audience, non-JWS and a forged signature.

  Two mistakes of mine it caught: I assumed a wrong expected issuer yields `ISSUER_MISMATCH`, when the
  core honestly stops at key lookup and says `UNKNOWN_KID` — the assertion was wrong, not the code;
  and `WasmError`'s message prefixed the code onto a `Display` that already had it, producing
  `MONACA_X: MONACA_X: …` in every log line.

  **The loader now picks between them.** Native first — it is the faster path and the one every
  existing deployment already has — and wasm second, which on a platform with no `.node` is not a
  fallback but the only implementation there is. The glue loads through `require` because
  `--target nodejs` emits CommonJS: an `await init()` would turn every consumer's construction into an
  async API for no benefit. `isWasm()` reports which one answered.

  **Parity is checked the way the requirement words it.** `wasm-differential.mjs` compares the wasm
  build against expected values, i.e. the contract as I understand it.
  `wasm-native-parity.mjs` loads **both** builds in one process and compares them member-for-member on
  identical inputs — the stronger claim, and it also covers cases nobody enumerated. Comparison is
  structural and key-sorted (member order is not part of a JSON contract) but a key present on one side
  and missing on the other still fails.

  Three of my own mistakes it caught, all of the "green but proving nothing" kind. **`verifyAccessToken`
  is a method on `Verifier`, not a module function** — calling it off the module gave
  `undefined is not a function` on *both* sides and the comparison reported that as agreement: five
  checks passed while nothing was tested, so a code comparison now requires a real `MONACA_*` string.
  **The wasm build emitted `grant_id` while the napi build emits `grantId`** — a genuine §4.2
  discrepancy, found only because the two were finally put side by side; a caller swapping
  implementations would have lost the grant silently. And **a `defineProperty` shim was non-writable**
  while the exports re-assigned it, so the loader threw on a module object napi makes non-configurable.

- **Tool-level Cedar policy (R6-05)**: the scope map answers a coarse question — does the caller hold
  `tools:write`? That is the right gate for "may this caller touch this server at all" and the wrong
  gate for "may this caller delete *this* note". A scope string cannot express the second, so every
  deployment either over-grants or writes the distinction into application code. An optional
  `toolPolicies` authorizer, evaluated by Cedar, supplies the missing layer.

  **Ordering is coarse-to-fine.** Scope is asked first: it is cheap and its answer is actionable. A
  caller that fails it never reaches the policy engine and so never learns what the finer rule would
  have said — a refusal must not become an oracle for the tool's requirements.

  **Default deny**, from Cedar's own semantics: no matching `permit` means deny, and with
  `toolPolicies` configured an unlisted tool is refused. An unlisted tool is an unconsidered tool.

  **A policy set that does not parse throws at construction.** It must not degrade to "deny
  everything" quietly, because that is indistinguishable from a working restrictive deployment and
  the operator would only hear about it from user complaints. **An evaluation error, by contrast, is
  a denial** reported through `onError`: unlike a parse error it can be request-specific (an
  attribute of the wrong type for this principal), so failing that one call closed is right and
  failing the process is not.

  The refusal is `403 MONACA_POLICY_DENIED` with the **plain** challenge — not `insufficient_scope`,
  and with no `scope=` parameter, because the caller already holds the required scope and naming it
  would point at a fix that does not exist. The audit record is `tool.denied` with
  `reason: "policy_denied"`; reporting `insufficient_scope` there would send an operator to the wrong
  subsystem.

  The principal is the **agent** (`act.sub`) for a delegated token and the account otherwise: using
  `sub` alone would make every agent of one human indistinguishable, and a per-agent rule
  unwritable. `context` carries `principal_id`, `scope`, `org`, `tid`, `aud`, `grant_id`.
  `principal_id` is repeated there because **Cedar 4 has no `principal.id` operator** — without it a
  policy cannot compare the caller to a fact at all. It is filled from the verified token, never from
  the request, so the caller cannot claim to be someone else. That makes the motivating rule
  expressible: `when { context.resource_owner == context.principal_id }`.

  **Two mistakes of mine the tests caught.** The first version omitted `entities`, which Cedar's
  stateful entry point requires — every evaluation threw, and the fail-closed path turned it into a
  silent blanket denial. The second was a vacuous test: I asserted `expect(result).toBeDefined()`
  instead of the decision, which would have passed no matter what the engine did. Both are the kind
  of thing that looks green and proves nothing.

  **Not done:** Cedar *entity data*, so a policy cannot traverse relationships
  (`principal in Role::"admins"`). Entity data would have to be fetched per request; the
  context-based form covers the tool-level rules this requirement asks for. 22 new tests (11 engine,
  11 guard) cover permit/deny, default deny, ownership, `forbid` overriding `permit`, parse failure
  throwing, evaluation errors denying and reporting, two authorizers not colliding, the audit reason,
  and a batch being refused whole.

- **Revocation streaming to verifiers (R6-04, server side)**: access tokens are self-contained JWTs,
  so a resource server cannot read `grants.revoked_at`. Until now the only way it learned a grant had
  been revoked was waiting for the delegated-token TTL to drain — and with multi-hop chains (R6-01)
  that is one full TTL **per remaining link**, so the deepest chain is the slowest to die.

  `tenant.revocation_log` is an **append-only, monotonically numbered log**, not a set of "currently
  revoked" rows, and that distinction is the feature: a set can only answer "what is revoked now",
  and a revocation pruned from a set is indistinguishable from one that never happened — so a
  reconnecting verifier would silently keep honouring a grant it never heard was revoked. `seq`
  (`bigserial`) is the cursor; `id:` carries it; `Last-Event-ID` resumes from it and `?since=` does
  the same for non-`EventSource` clients. **The header wins when both are present**, because a browser
  sends `Last-Event-ID` automatically and a client cannot override it per retry — honouring the stale
  `?since=` would replay from the original position on every reconnect.

  **The log row is written inside `revoke_grant` itself**, in the caller's transaction. `grants` lives
  in the org schema, so the revoke happens on the org connection; publishing from anywhere else would
  mean the `UPDATE` and its publication are no longer one transaction. That property is what makes "a
  grant cannot become revoked without a verifier being told" true rather than aspirational.
  `revoke_access_token` does the same for a single `jti`, and only for a **new** revocation, so a
  repeated RFC 7009 call does not make every verifier re-process it.

  **Replay and live are the same query** — `WHERE seq > cursor ORDER BY seq` — so there is no
  in-memory ring that could drift from the database and no window between "catch up" and "subscribe"
  in which a revocation could be lost. The stream **polls** rather than listening on a channel: a
  channel is faster but only within one process, so a revocation applied on instance A would never
  reach a verifier connected to instance B. Polling the table is the version that stays correct when
  the deployment grows a second replica.

  An unreadable store emits `event: error` rather than going quiet, because silence must not be
  indistinguishable from "nothing was revoked".

  **Two real defects surfaced here, both 500s on the revoke path, both invisible to the unit tests.**
  First, a `bigserial` primary key needs `USAGE` on its sequence, and table DML rights do not imply
  it — `permission denied for sequence revocation_log_seq_seq`. Second and more interesting: the log
  is written on the **org** connection, and an org role's tenant-schema grants are an enumerated list
  fixed at provisioning time, so a table added by a later migration is not writable by orgs that
  already existed — `permission denied for table revocation_log`. The first broke a fresh bootstrapped
  deployment, the second a migrated one, and a fresh deployment testing alone would have hidden the
  second. Both are now re-granted from `migrate`, so bringing a deployment up to date is one command
  rather than "and remember to re-run bootstrap".

  Verified on HK, 8/8: stream requires the internal secret (401 without, 401 wrong); a fresh
  subscriber with no revocations gets nothing; revoke → `204`, and the stream delivers
  `id: 1 / event: revoke / data {kind: grant, id: grt_…, seq: 1}` within seconds; `?since=1` yields
  nothing new; **a reconnect with `since=0` replays the revocation the client missed**;
  `Last-Event-ID` wins over `since=0`; a second revoke answers `404` and the log still holds exactly
  one entry.

  **Not done when the server half shipped, and the requirement stayed partial because of it:** no
  verifier consumed the stream. That gap is now closed — see the verifier-side paragraph below.

  **The verifier side** (`@monaca/mcp`): `RevocationLog` is the local cache the architecture asks for
  (§4 — pure, no I/O, no native import) and `streamRevocations` feeds it. The guard takes an optional
  `revocations: RevocationLookup` and refuses with `401 MONACA_TOKEN_REVOKED` **after** verification
  and **before** the scope checks — after, so the lookup never runs on an unauthenticated token;
  before, so a revoked token cannot learn which scopes it would have needed. **Both identifiers are
  consulted**: `grant_id`, because a grant revocation must reach tokens already minted from it, and
  `jti`, because a single-token revocation has no grant to match on. Checking one would leave the
  other kind silently ineffective.

  The cache cannot resurrect a token: an entry carries `expires_at` (the instant past which
  everything it could affect has expired on its own), only a *live* entry counts as revocation, and
  pruning is a separate operation with a grace window so a clock a second behind cannot un-revoke
  anything. The cursor is the `seq` of the last applied event and survives a disconnect; an
  already-expired event still advances it, or every reconnect would re-fetch that event forever.

  `revocations` is optional, and that is honest rather than silent: without it the resource server
  falls back to the delegated token's TTL. 30 new unit tests (7 guard, 23 cache/stream) cover the
  resume-with-`Last-Event-ID` path, malformed frames being skipped without tearing down a working
  stream, `event: error` surfacing instead of going quiet, and a `503` being retried rather than read
  as "nothing is revoked".

- **CIBA backchannel approvals (R6-02)**: an agent asks a *human* to approve something, out of band,
  and that human's already-signed-in browser is the approving device. No short code, no second screen
  — that is the difference from the device flow, and it is why the account centre owns the approval.

  **The request is bound to one account at creation.** `login_hint` names the human; the row stores
  that account and the approval handler matches against it. Without the binding, whoever learned an
  `auth_req_id` could approve, and "a human in the loop" would mean "any human who saw the string".
  An unknown hint answers a plain `400` rather than a distinguishable message, so `bc-authorize` does
  not become an account enumerator.

  **One approval mints one token.** The row moves `approved → consumed` inside the polling
  transaction, so a replay finds `consumed` and gets `invalid_grant`. **Polling costs something**: a
  `pending` request polled faster than the advertised `interval` answers `slow_down`, so the endpoint
  cannot be turned into a busy-loop against the database.

  Error codes stay distinct because they mean different things to the caller: keep polling
  (`authorization_pending`), back off (`slow_down`), stop — the human said no (`access_denied`), the
  window closed (`expired_token`), or stop — this handle is not usable (`invalid_grant`, one answer
  for unknown/wrong-client/consumed so it cannot be probed).

  Two smaller decisions with reasons. `requested_expiry` is **clamped** to 600 s rather than refused:
  a client asking for longer gets the ceiling, and the response carries the true `expires_in`, so the
  agent is never misled about the time it actually has. And `binding_message` is bounded at 140
  characters **counted as characters, not bytes** — a 140-character Chinese message is 420 bytes and
  must be accepted; the bound exists because a paragraph is not something a person can meaningfully
  consent to on a small screen at a glance.

  The approving page is `/account/approvals`: `GET` lists what is pending for the session account,
  `POST /{id}` decides. Both self-scoped, and a request belonging to somebody else answers the same
  `404` as one that does not exist.

  Verified end to end on HK, 10/10: discovery advertises the endpoint and both new grant types;
  `bc-authorize` → `200` with `expires_in=120`; polling before a decision → `authorization_pending`;
  polling again immediately → `slow_down`; the approver sees exactly one pending item with its
  binding message; approval without a cookie → `401`; approval → `200`; the next poll issues a token
  with an `id_token`; replay → `invalid_grant`; a denied request → `access_denied`; unknown and
  missing `login_hint` → `400`.

- **Multi-hop token exchange (R6-01)**: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`
  exchanges a delegated token for a narrower one, one link deeper — root (depth 1) plus two exchanges
  reaches the cap of 3, and the next hop is refused.

  **Each hop narrows against its immediate parent**, not against the root: scope ⊆ parent, `aud`
  byte-identical, `exp` not later. That distinction is not pedantry — it is the difference between
  "this hop tried to widen" and "this hop asked for something the chain gave up two steps ago", and
  the two want different fixes. The property test asserted against the root at first, failed, and was
  right to fail: the refusal is relative to the parent, and the test now says so.

  **The cap refuses; it does not truncate.** A truncated chain would mint a token whose `act` names
  an agent that did not make the call — the one lie an audit trail must never tell. The refusal is
  `invalid_grant` with `delegation depth 4 exceeds the cap of 3`, so the numbers are in the message an
  operator reads.

  **Depth is read from the subject token's own `act` chain**, never from a caller-supplied number. A
  client-chosen depth is advisory at best; a client wanting more hops would simply send a smaller n.

  **The subject token must be genuinely this tenant's and still live** — verified against the
  tenant's keys, same `iss`, `jti` not revoked — and a token with **no `act`** is refused, because it
  is not a delegated token and accepting it would let a plain user token become one that claims an
  agent acted. The new chain puts the current caller on top and pushes the previous chain down
  (`act = {sub: caller, act: previous}`), so each hop adds exactly one link and the structure cannot
  disagree with the counter. Audited as `agent.token.exchanged` carrying `depth` and `parent_jti`,
  which is what lets an operator reassemble a chain from the log alone.

  **A real defect surfaced here.** `agent_token` refused every grant type except
  `client_credentials` — which meant the agents, the exact principals that need to hand a narrower
  token to a sub-agent, could not exchange at all. The feature was implemented, wired, unit-tested
  and completely unreachable for its intended caller. Nothing in the code review showed it; the
  end-to-end run did, on the first attempt, with `unauthorized_client: an agent may only use
  client_credentials`. The gate now admits `token-exchange` and still refuses everything else.

  Verified end to end on the HK `MONACA_ENV=ci` instance with a real ES256 assertion:
  root `act_depth=1` → exchange → `2` → exchange → `3` → next hop `400 delegation depth 4 exceeds
  the cap of 3`; widening after narrowing `400 invalid_scope` naming `tools:write`; a plain admin
  token `400 subject_token is not a delegated token (no \`act\`)`; wrong `subject_token_type`,
  garbage token and missing `subject_token` all `400`.

  Property coverage is deterministic enumeration rather than `proptest` (not a dependency of this
  workspace): 25 scope-relation combinations × 2 hops, asserting at every hop that the chain never
  produces a scope its parent lacked.

- **Self-service agent grants (R6-03)**: a grant used to require a tenant administrator, so
  every agent delegation needed somebody with management credentials. The account centre now offers
  it to the account itself: `GET`/`POST /t/{tenant}/account/agent-grants` and
  `DELETE …/{grant}`, on the session cookie.

  **Self-service is structural.** There is no `account_id` member anywhere in the module — the
  delegating account is whatever the cookie resolves to, so "approve a grant for somebody else" is
  an argument that does not exist rather than a check that could be forgotten. `DELETE` looks the
  grant up by `(grant, account)` and answers the same `404` for someone else's grant as for a
  nonexistent one.

  The invariant, and the two rounds it took to get right:

  1. **First version read only `member_roles`.** That table is the *later* fine-grained mechanism;
     `members.role` (`owner`/`admin`/`member`) is the original and authoritative one. On a fresh
     tenant `member_roles` is empty, so an org **owner** looked like they held no scopes and the
     endpoint refused the one account that obviously should be allowed. Found by running against a
     real database, not by reading the code.
  2. **The fix then over-corrected.** It let a privileged account delegate *anything* when the org
     defined no roles, and verification promptly showed an owner approving `tools:admin` — which is
     precisely the escalation this module exists to prevent. The corrected rule is the
     **intersection of org-defined and account-held scopes**: owner/admin hold what the org defines,
     member holds its `member_roles` union, and an org that defines nothing can delegate nothing. An
     owner's *administrative* rank is not a delegated *scope*; the two are different systems, and
     conflating them reopened the hole.

  That second failure is worth stating plainly: the bug was in the check that was supposed to be the
  security boundary, it passed compilation, and only an end-to-end run against a real tenant caught
  it. It now has a unit test asserting the exact case (`an_owner_of_an_org_with_no_roles_may_delegate_nothing`).

  Auditing keeps the two authorities distinguishable: approval appends `grant.approved` (not the
  administrator path's `grant.created`), withdrawal appends `grant.revoked` with `"by":"account"`,
  and `grants.created_by` is the account. Revoked grants stay in the list — the page is also the
  record of what was once approved, and a withdrawal that vanished would be indistinguishable from
  one that never happened.

  Verified end to end on HK: approve `tools:read` → `201`; approve `tools:admin` → **`403`**;
  unauthenticated → `401`; `?account_id=<someone-else>` → `201` but the grant belongs to the session
  account; list shows revoked and active correctly; withdraw → `204`, again → `409`; `?active=true`
  drops the withdrawn one.

  **The hosted page** now exists: an "Agent grants" block on the account centre that lists approvals,
  approves one and withdraws one, with English and Simplified Chinese copy and nine API-level tests.

  The page deliberately does **not** re-implement the scope policy locally. It sends what the account
  typed and, when the server answers `403`, shows the server's message — which names the offending
  scope. Predicting the rule in the browser would mean two implementations of one security decision,
  and the browser's copy is the one that would drift and be wrong. Worse, neither direction fails
  honestly: a permissive local check would make the page *feel* validated while the server quietly
  refused, and a restrictive one would hide approvals the server would have allowed — in both cases
  the account is told something untrue about its own authority.

- **A data-subject export, and the audit gap it exposed (R10-02)**: `GET /t/{tenant}/account/export`
  returns the signed-in account's own data — `profile`, `sessions`, `authorized_apps` and
  `audit_references` — as one attachment with `no-store`.

  **Self-only by construction.** There is no account parameter: the account is whatever the session
  cookie resolves to. A comparison guard (`if path_id == session_id`) is a check that can be
  forgotten or inverted; the absence of a parameter cannot be. The negative test still runs, because
  "structurally impossible" is a claim worth falsifying rather than asserting.

  Three deliberate omissions, each with a reason rather than a shrug:

  - **Credentials** — password hashes, TOTP seeds, backup-code digests, passkey public keys. Handing
    them to a caller who already holds the session would give an attacker who stole one session the
    material to keep breaking in, and they are not data anyone can act on. `profile.mfa` reports
    *whether* each factor is enrolled, which is the readable part.
  - **The actor chain and payload of audit events.** An event about this account may have been
    performed by an administrator, whose id is that person's data, and a payload may name third
    parties. A subject export must not become a way to enumerate other people. The export lists
    *references* — seq, id, time, action, decision, and `capacity: {actor, subject}` — which is what
    a subject needs in order to ask the controller for detail.
  - **Org-chain events.** The manifest names the chain it read (the tenant chain). A per-org walk
    would multiply the query count by a tenant-defined number and still be incomplete, so the
    document says which chain it covers instead of implying it covers all of them.

  `capacity` is a separate member rather than an implication because "I did this" and "this was done
  to me" are different facts; without it a client would render an administrator's suspension as the
  account's own action. The reference is built from the same JSON the SQL predicate matched on
  (`actor_chain @> [{id: …}] OR subject_ref = …`), so the query and the rendering cannot disagree
  about why a row was selected — a malformed chain answers "not the actor" in both. `AuditFilter`
  could not express this: it ANDs `actor` and `subject`, so "this account, in any capacity" needed a
  dedicated query rather than two filtered reads glued together (which would also have had to merge
  two independently ordered pages).

  **The verification found a real security gap.** The first run produced an export with zero audit
  references, and the cause was not the export: `PATCH /t/{tenant}/account` changed a display name,
  username, avatar or locale and wrote **no audit event at all** — while every other route on that
  page (deletion, consent, password, MFA, email change) does. A profile change is exactly how
  somebody notices their account was altered by a person who borrowed their session, so the silence
  was a compliance hole, not a cosmetic one. It now appends `account.updated`, with the payload
  listing *which* fields changed and never their values — a username is a sign-in identifier and a
  display name can be personal data, and an operator who needs the old value can reconstruct it from
  the surrounding events rather than finding it in a chain that gets exported to a SIEM.

  Verified end to end on the HK `MONACA_ENV=ci` instance: export shape and headers; no credential
  markers in the document; `401` without a cookie; `?account=<someone-else>` ignored and a path
  suffix `404`; and after a profile change the reference appears with `actor: true, subject: true`.

- **A verifiable audit export (R10-01, partial)**: `GET /v1/audit/export` and
  `GET /v1/orgs/{org}/audit/export` publish a contiguous range as NDJSON — one manifest line, one
  record per row, one trailer — for archiving or feeding a SIEM. `scripts/verify-audit-export.ts`
  (`bun run audit:verify`) checks an export **without importing any Monaca code**, which is the
  property that makes the format worth having: a recipient must not have to trust, or run, the
  server that produced the artifact.

  The decision worth recording is about *what goes in the record*. The export does **not** reuse the
  list endpoints' `audit_json` shape, because that shape always emits `grant_id` and `jti`, possibly
  as `null`, and RFC 8785 treats an absent member and a null one as different bytes. A recipient who
  took the list shape, stripped the chain fields and re-canonicalized would compute a digest that
  never matches — and would blame the chain rather than the serializer. The record instead
  serializes the `AuditEvent` itself, so the omission rules come from the same `serde` attributes
  the hash was computed under. To keep that single-sourced, `AuditRow::stored_event()` is now the
  one place a row becomes an event; verification and export both call it, where previously the
  conversion was inlined in `audit_verify` and a second copy would have drifted.

  `monaca-audit::verify_range` is deliberately separate from §8.4's `verify_chain`. The §8.4 walk
  answers "is the whole chain intact", so a range that stops before the head must report
  `head_mismatch` — right for its question, useless for an export, which by nature publishes a slice
  and would then always look broken. `RangeIntegrity` answers what an export can honestly answer
  about itself: every included row recomputes to its stored digest, and every row links to its
  predecessor or to an anchor taken from the row *before* the range. The docs say plainly that this
  does not prove the range belongs to the chain the server claims — only an anchor held outside the
  server closes that — and `head` is presented as the server's claim next to the material to check
  it against.

  Two defects the verification caught, both real:

  - **An empty chain exported as an error.** `?from=1` on a tenant with no events clamped `to` to 0
    and then hit the "`to` before `from`" guard, answering `400`. That tells an operator that
    exporting a brand-new tenant's (empty) audit log is invalid. Explicit backwards bounds are still
    `400`; a range that comes out backwards *because of clamping* now exports zero records.
  - **The read-only check was vacuous.** The first version extracted `head.seq` with a `sed` that
    did not match the actual JSON, so both "before" and "after" were empty strings — and empty equals
    empty, so the check passed while proving nothing. Rewritten to parse the JSON; the head is now
    genuinely shown unchanged across an export.

  Not done, and not claimed: Syslog push, OTLP log export and object-storage archival. All three are
  push transports needing external endpoint configuration and retry semantics; the pull-based NDJSON
  export is a different shape of work, so this row stays **partial** rather than closed.

- **A self-serve walkthrough that CI executes (R8-07)**: the docs index was organised but the
  onboarding claim — "a new developer gets through R1-01 without an administrator" — was prose, and
  prose rots silently. `docs/walkthrough-dcr.md` is that flow end to end (discovery → dynamic client
  registration → PKCE authorize → user sign-in → token → verify the id token → revoke, then prove
  the revocation with introspection), with a copy-pasteable command and a success criterion per
  step. `scripts/e2e/docs-walkthrough.ts` runs **the same steps** against a live server as 17
  assertions, and `rust.yml` runs it in the e2e job: if an endpoint changes shape or a step in the
  walkthrough is wrong, the script fails before a reader hits it.

  Two things the walkthrough is careful to say, because getting them wrong is the usual failure:

  - The id token is **verified**, not decoded, with `algorithms` pinned to `ES256`. A decoded
    payload proves nothing, and an unpinned algorithm accepts a token that names its own.
  - Registration is **open in dev/CI but needs an Initial Access Token in production**, and the doc
    says so where step 2 is, rather than letting a reader discover it as a `401` on a real
    deployment.

  Writing the check against the real server caught the doc's own first draft: it said the authorize
  redirect carries the interaction id *in the path*, but the id is a `?interaction=int_…` query
  parameter. That is exactly the kind of error a human reader would have hit and blamed on the
  product. Verified end to end on the HK `MONACA_ENV=ci` instance: 17/17 checks.

- **The OpenAPI drift check now covers every operation (R8-09)**: the drift test asserted thirteen
  hand-picked paths, which cannot notice the failure it exists to catch — a route added to `SURFACE`
  and forgotten everywhere else. It now compares the whole declared set (202 operations) against the
  document and names any missing pair, and a second test asserts every published operation answers
  with at least one response. The check is deliberately one-directional: `SURFACE` lists only the
  operations documented *by overlay*, because the typed slice (`/healthz`, `/version`, `/metrics`,
  `/v1/rate-limits`, and annotated management operations like `/v1/clients` and `/v1/hooks`) is
  documented from its `#[utoipa::path]` attributes and is not in `SURFACE` at all; demanding the
  reverse direction would fail on every correctly annotated endpoint.

  The coverage floor was dishonest and is fixed. It measured `openapi_document()` — the operations
  `utoipa` derived, which are exactly the ones that already carry a schema — so it reported a
  flattering ratio over a set chosen to flatter. It now measures the whole published surface (208
  operations, generated plus overlay) and the floor is 22%, the real value when the measurement was
  widened. Response-schema coverage remains **47/208 (22.6%)**: incremental, guarded against
  regression, and not claimed as complete. That is the honest state — the requirement's acceptance
  is that the drift check covers every operation, which it now does.

  Found in the process, and worth stating because nobody would have noticed otherwise: the committed
  `spec/openapi.json` was **stale since batch-o**. The CI drift check only *warns* during bootstrap
  (by design, §10.6), so six operations added in this batch — the four `/v1/hooks` routes and the two
  webhook dead-letter/replay routes — were served by the running server but absent from the
  committed document, and therefore from `packages/sdk/src/schema.gen.ts`: the SDK could not call
  endpoints the server had been exposing for two rounds. The artifact was refreshed from CI's
  `codegen` output (the documented `bun run fetch:native` path) and the SDK types regenerated. The
  new tests would now catch the *source* half of that (a declared route missing from the live
  document); the *artifact* half still depends on the drift step, which warns rather than fails by
  design.

- **A breached-password check, locally (R2-05)**: `spec/breached-passwords.sha256` ships 302 digests
  of the passwords that appear in every public breach dump, compiled into the server with
  `include_str!`; `monaca_crypto::is_breached_password` hashes the candidate and binary-searches the
  sorted table. A tenant's `password_reject_breached` (migration `tenant_68`, default **true**)
  gates it at the four places a password is set: sign-up, password reset, the account centre's
  change, and `POST /v1/accounts`.

  **Local, not network HIBP**, and that is the load-bearing decision. The check runs *in the request
  path* of every password change, so a third party there would make their outage a sign-up outage
  here, add a round trip to every change, and — with k-anonymity — still send the first five
  characters of the hash to somebody else. A local table trades completeness for availability and
  privacy, and completeness is the property the requirement can live without: it asks that a
  password *known to be breached* be refused, and the passwords in every dump are exactly the ones
  in the file. Only digests are stored, so the table reveals nothing that is not already public, and
  nothing about the candidate crosses the wire — the plaintext never leaves the process.

  Two details worth stating because they are easy to get wrong:

  - The refusal names the **class** of problem, never the entry: naming it would turn the endpoint
    into an oracle for "is this exact password breached", which is fine to ask a public list and bad
    to ask this tenant's server.
  - The check runs when a password is **set**, not when it is verified, so an existing account whose
    password predates the table keeps signing in until its next change. Turning the switch on
    defaults to protecting new passwords without locking anyone out.

  Found while verifying: `kinds::WEAK_PASSWORD`'s problem title was "Password too short", accurate
  when length was the only rule and a lie once complexity, repetition, rejected words and the breach
  table all answer with the same kind — a 20-character breached password was reported to the user as
  "too short". The title now names the class ("Password does not meet the policy") and the `detail`
  carries the specific reason.

  Verification: `rust.yml` green (fmt/clippy, nextest, both builds, codegen, e2e, bench). End to end
  against a `MONACA_ENV=ci` instance on the HK host: `password` → `400 MONACA_WEAK_PASSWORD`;
  `p@ssw0rd` (complex-looking but breached) → `400`; a strong unique password → `201`; with
  `password_reject_breached=false` set via PATCH, `password` → `201`; and the public
  `GET /t/{tenant}/sign-in-experience` reports the flag.

- **Requirement rows reconciled with reality.** Four rows in `docs/requirements.md` described work
  that already existed, so a reader planning from the table would have re-scoped it. R8-03 (sync
  hooks) and R8-04 (webhook dead letters and replay) were both closed in this batch but still read
  "M2 计划" and "失败即弃"; R7-01 (the console audit page) read "只读 org 链" while `AuditPage.vue`
  has carried both scopes, filters, cursor pagination, verification and the read-only/write tier
  split for some time; R13-04 was implemented but its status column still held a sentence rather
  than a state. Each was checked against the code before the row changed — `hooks.rs` for R8-03, the
  34 `dead_letter`/`replay` references in `webhooks.rs` for R8-04, and `audit-filters.test.ts`'s
  four-tier assertion for R7-01 — rather than inferred from the commit log. With R2-05, R8-07, R8-09
  and R10-02, R6-03, R6-01, R6-02, R6-04, R6-05, R8-08, R11-02 and R13-03 closed in this batch,
  and R10-01 partial, the table stands at 36/77 implemented.

- **R3-01 closed: SCIM Groups now round-trip membership (39/77).** SCIM `Users` was already verified;
  the remaining `Groups` surface had a defect that only a real request exposed: `GET /Groups` rendered
  `members` as an empty array even after a group was created with a member. An IdP reconciling from
  that list would see every group as empty and either remove its members or re-add them on every
  sweep. The list path now reads `group_members` per group, and group creation validates every member
  and writes the group plus memberships in one transaction, so a stale member id returns `400`
  without leaving a half-created group behind. Empty member `display` values are omitted per RFC
  7643 §4.1.2.

  Evidence: a DB-backed round-trip test asserts that POST response and GET list both carry the member,
  that an unbound key is refused with `400`, and that a rejected member leaves no group; 36 SCIM tests
  pass. The final real-HTTP script exercises 17 checks, including `401` without a key, `401` under the
  wrong tenant slug, `400` for a misspelled or unbound group, `409` for a duplicate, `204` on delete,
  and `404` on a repeated delete. `docs/requirements.md` now stands at **39/77 implemented** with no
  partial row. Known follow-ups are recorded in the row: the existing `management:full` key scope is
  still used instead of ADR-0007's `scim:users`, SCIM errors are still problem+json, and
  `source=scim` for externally owned accounts remains undecided.

## Not in these batches

Consent/interaction storage beyond the three state tables, Redis-backed rate limiting (the
database counter is the M0 shared gate), WAL/PITR, KMS-backed KEK, KMS key rotation. Per-IP
limiting and a console UI for rate-limit configuration moved into Batch F above. The rest are
either follow-ups to B/C or require infrastructure decisions outside this repository.

### Deferred with a reason: the wasm build of `monaca-core` (R8-08)

R8-08 asks for a wasm build of the verifier for edge and browser use, verified by differential test
against the napi build. It is the one Batch S item left, and it was assessed rather than attempted
blind, because it cannot be built on the development machine (no Rust toolchain, §2) and each CI
attempt costs a full round trip.

What the assessment found, so the next attempt starts from fact:

- `monaca-core` verifies with `jsonwebtoken` on the **`rust_crypto`** backend, not `ring`, so the
  signature path itself is wasm-compatible. That was the main thing to check and it is fine.
- The obstacle is `monaca-types`: it generates UUIDv7 with `Uuid::now_v7()`, which needs `getrandom`.
  Under `wasm32-wasip1` that requires an explicit backend (`--cfg getrandom_backend="wasm_js"` for
  getrandom 0.3, or the `js` feature on 0.2). The napi-rs v3 CLI is documented to set this, but it
  has to be confirmed against the pinned version rather than assumed.
- The napi-rs wasm target also pulls `@napi-rs/wasm-runtime` at load time (installed here as a
  devDependency at 1.2.5; it brings `@emnapi/*`). The hand-written loader in
  `packages/core/index.js` — which exists because the binaries are CI artifacts, §2.4, not npm
  packages — would need a wasm branch that instantiates through that runtime instead of
  `require`-ing a `.node`.

So R8-08 is not blocked by the crypto, it is blocked by build plumbing that has to be iterated in
CI. It stays P2 and last, behind the P0/P1 items in this batch, on the grounds that an unverifiable
build attempt is a worse use of a round than a verifiable one. When it is picked up, the shape is:
a `wasm` job in `rust.yml` running `napi build --target wasm32-wasip1`, the artifact added to
`scripts/fetch-native.ts`, a wasm branch in the loader, and the existing differential test in
`packages/core/test/core.test.ts` extended to assert napi-vs-wasm agreement on the same token
corpus it already uses against `jose`.


## Batch T — directory surface: R3-02, R3-04, R3-05

Three requirement rows were attempted in one batch, in parallel worktrees with disjoint write scopes:
the lead owned `routes.rs`, `openapi.rs`, `migrate.rs`, `protocol.rs` and `docs/`, and each
contributor owned only its own new modules. That split worked — the only shared-file conflicts were
migration numbers, resolved by assigning 72/73/74 in merge order.

**What the batch proved.** `rust.yml` is green on the merged branch: `check`, `build (linux)`,
`build (windows)`, `test` (which executes the 17 LDAP unit tests, the 23 bulk unit tests and the 17
custom-field unit tests), `codegen`, `e2e`, `wasm` and `bench`. The migration chain is contiguous
through `tenant_74`, `M0_ACTIONS` is 109 and matches `docs/contracts/m0.md` §8.1, and the generated
`spec/openapi.json` / `spec/events/` were refreshed from the CI `codegen` artifact (that refresh also
cleared pre-existing drift: `ciba.*`, `grant.approved`, `group.*` and `agent.token.exchanged` schemas
had never been committed).

**What the batch did not prove, and why none of the three rows is counted.** Real HTTP verification ran
against a CI binary on the HK instance: 48 assertions covering custom fields (20) and bulk
import/export (18) passed, including every negative case each acceptance names — wrong type, over-long
value counted in bytes not characters, a value outside a closed set, an unknown key, a missing required
field, all four reported in one round; and for bulk, a replayed idempotency key, the same key with a
different body, an all-or-nothing refusal that leaves no account behind, and an export whose audit row
carries the count. Three clauses remain unobserved and each is the reason its row stays at
"部分实现": the `monaca:attributes` claim was never seen in a decoded token (the scripted PKCE walk did
not recover the interaction id from the hosted page's redirect), sign-up carrying custom fields was
never exercised, the quota refusal was only unit-tested, and no live LDAP/AD directory was contacted at
all. The first two were closed in a follow-up round — the hosted flow answers the interaction id as a
query parameter of its sign-in redirect, sign-in returns `redirect_to` in a **JSON body** (not a
`Location` header) and consumes the interaction in the same call, confidential clients authenticate at
the token endpoint with **Basic** rather than form fields, and `/v1/usage` nests the counter under
`users` — so custom fields and bulk import/export are now counted as implemented (41/77) with a
directory connector still open.

The connector was then exercised against the reference directory mock. Every negative held: a
non-loopback `ldap://` and any `ldaps://` are refused with the ADR-0008 rationale, the bind secret is
never echoed, an empty password is refused before a socket is opened, a wrong password is 401, an
injection candidate comes back 401 with the mock recording `(uid=alice)` rather than a filter
fragment, and a duplicate connector is 409. The positive path did not: the service bind and the
search both succeed at the directory, and then `ldap.rs` abandons with "the directory sent a malformed
response" — the `SearchResultEntry` decoder does not accept the reference encoding. That is a real
interop defect — but not where it looked. The decoder was fine; the search loop dispatched on
`decode_element(&frame).tag`, which is the **envelope** tag (`0x30` for every LDAPMessage) rather than
the protocolOp inside it, so every real response fell through to "unexpected search response". A unit
test built from a hand-written vector could not have caught this, because the vector shares the
author's misreading; the test that pins it now asserts against the octets captured from the live
exchange. After the fix the same script is 8/8: the directory password is accepted, the JIT account
appears, an empty password is refused with the mock's bind counter unchanged, and an entry whose
`mail` belongs to another domain is 403 with no account created.

**Four failure modes worth remembering**, because each cost a CI round (10–13 minutes) that a local
toolchain would have saved:

1. **Never-compiled Rust can be syntactically wrong.** Three `sqlx::query_as::<_, T>(` calls were
   missing a closing parenthesis and one `const` array ended in `,` instead of `;`. Reading for
   meaning does not catch this. A bracket-balance pass over every new file catches the class in
   seconds, and `cargo fmt` reports it as a parse error in the first CI job.
2. **`#[utoipa::path]` infers a request body from the handler's arguments.** A handler taking
   `body: Bytes` therefore demands `Bytes: ToSchema`, which does not exist. Declaring
   `request_body = serde_json::Value` fixes it and keeps every documented body on one type.
3. **`.expect()` on `Result<T, E>` requires `E: Debug`.** The hand-written CSV reader's error and
   table types had no `Debug` derive, which is invisible until a test calls `.expect()`.
4. **`Result<(), String>::unwrap_or_default()` yields `()`, not the error string.** The assertion
   then calls `.contains()` on the unit type. `.err().unwrap_or_default()` is the intended form.

**Two data-integrity notes recorded rather than fixed.** Bulk import re-implements the four statements
of `create_account` inside its own transaction because the existing method commits per account, and a
per-account commit is precisely the partially-applied batch the feature forbids; the duplication is a
known debt whose fix is a shared `insert_account_row(&mut PgConnection, …)` in `repo.rs`. And
`imp_` job ids use the §5.2 suffix encoding without a registered typed-id prefix, which is recorded as
a contract follow-up rather than done halfway.

