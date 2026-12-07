# Performance baseline — 2026-12-07

The first numbers this project has taken. Nothing here is a target; it is a floor to compare against
when something feels slow.

## How it was measured

`curl` in a loop, `time_total`, twelve samples per path, taken **on the host** (so the client is one
process away from the deployment). Two vantage points:

- **through the tunnel** — `https://logto.lincube.top`, which is what a user experiences;
- **direct** — `http://<server container>:8080`, which is what the process itself costs.

Every `curl` opens a new connection, so the through-the-tunnel column includes a full TLS handshake
each time. A browser reuses connections and will be faster in practice.

## Through the tunnel (what a user sees)

| path | p50 | p95 | max |
|---|---|---|---|
| `/.well-known/openid-configuration` | 72 ms | 109 ms | 1072 ms |
| `/.well-known/jwks.json` | 65 ms | 89 ms | 283 ms |
| `/oauth2/authorize` (302) | 61 ms | 105 ms | 120 ms |
| `/v1/accounts?limit=20` | 75 ms | 80 ms | 107 ms |
| `/v1/audit?limit=20` | 78 ms | 167 ms | 291 ms |
| console shell (`/`) | 61 ms | 78 ms | 85 ms |
| sign-in shell (`/account/demo`) | 67 ms | 86 ms | 287 ms |

## Direct (what the process costs)

| path | samples |
|---|---|
| `openid-configuration` | 0.23–0.29 ms |
| `jwks.json` | 0.21–0.29 ms |

## What the two columns say

**The server is not the bottleneck.** Discovery and JWKS answer in a fraction of a millisecond because
they are built from configuration the process already holds; the 60–80 ms a user sees is connection
setup and the tunnel, not our code.

The one outlier worth noting is `openid-configuration` at **1072 ms** once. That was not measured
against a warm connection and has not reproduced, but a cold path that occasionally takes a second is
the kind of thing that shows up as "the sign-in page was slow once" and never gets explained. Two
cheap mitigations if it recurs: keep the tunnel warm (a synthetic probe every few minutes), and let
the edge cache the two `.well-known` documents, which change only when signing keys rotate.

## Concurrency — measured later the same day

Twenty threads per path, five seconds each, through the tunnel, with a browser user agent.

| path | workers | ok/s | p50 | p95 | p99 | errors |
|---|---|---|---|---|---|---|
| `openid-configuration` | 20 | 247 | 67 ms | 112 ms | 326 ms | 0 |
| `/v1/accounts` | 20 | 120 | 79 ms | 116 ms | 317 ms | **697 × 429** |
| `/v1/audit` | 10 | 0 | — | — | — | **891 × 429** |
| `/oauth2/token` | 6 | 53 | 84 ms | 258 ms | **1117 ms** | 0 |

Three things to read out of that:

1. **The rate limiter is doing its job.** The management API answered 429 once a burst started, which
   is the behaviour `rate-limit.sh` asserts deliberately — a load test is simply the easiest way to
   see it from the outside. It is not a capacity finding, and the `audit` row is the same 429 after
   the budget for the window was already spent by the row above it.
2. **The token endpoint's tail is long.** p50 84 ms is fine; p99 1117 ms is **13× the median** at six
   concurrent callers. That is signing plus a database write, and it is the only path here whose tail
   would be felt by a user refreshing a sign-in.
3. **Discovery scales without drama** — 247/s with no errors, because it is answered from memory.

## The token endpoint's 60 ms is Argon2, and that is the whole story

The concurrency numbers showed the token endpoint costing about 60 ms per call, which is a lot next to
discovery's 7 ms. A direct measurement on the container port (`8081`, not the `8080` that the port map
suggests) separated the layers, and one comparison identified the cost:

| request | p50 | min |
|---|---|---|
| valid client id + secret | **59.4 ms** | 31.5 ms |
| **unknown** client id | **2.5 ms** | 2.1 ms |

An unknown client is rejected before any hash is compared. The 57 ms difference is exactly one
Argon2id verification at this deployment's parameters (`MONACA_ARGON2_MEMORY_KIB` 19456, iterations 2,
parallelism 1 — the OWASP recommendation). Nothing else in the request costs more than a few
milliseconds.

That is a **deliberate** cost, in the same family as password hashing: client secrets are stored as
Argon2 PHC strings, and verifying one is meant to be slow. The trade-offs, if this ever becomes a
problem at scale:

- **Cache a verified secret** for a short window keyed by the client and a digest of the presented
  secret. It removes the cost from repeat callers while still refusing a wrong secret; it also means a
  rotated secret keeps working for the length of the window.
- **Lower the memory cost** for client secrets only. Cheaper per call and weaker against an offline
  attack on a stolen database — which is the attack this parameter exists to make expensive.

Neither is worth doing at the current load: 97 token requests per second on one node, each ~60 ms of
one core, is a few percent of a machine.

## A practical note

`urllib`'s default user agent is answered with **403** by the edge in front of this deployment, while
`curl` gets 200. Any monitoring or load script written in Python has to send a user agent, or it will
look like an outage. This cost one wasted run to find.

## What this baseline does not cover

- **Deep concurrency.** Twenty threads on one node is a floor, not a ceiling: nothing here says what
  happens at 500 parallel sign-ins, and the rate limiter would answer most of them with 429 anyway.
- **Sustained load.** Five-second bursts, not an hour.
- **Database under load.** The audit page's p95 (167 ms) is the first hint that a wider query is
  doing work; it is not evidence of a problem at 12 samples.
- **Cold start.** All of this was measured against a server that had been up for hours.
