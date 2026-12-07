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

## What this baseline does not cover

- **Concurrency.** Every number above is one request at a time. Nothing here says what happens at 50
  or 500 parallel sign-ins.
- **Database under load.** The audit page's p95 (167 ms) is the first hint that a wider query is
  doing work; it is not evidence of a problem at 12 samples.
- **Cold start.** All of this was measured against a server that had been up for hours.
