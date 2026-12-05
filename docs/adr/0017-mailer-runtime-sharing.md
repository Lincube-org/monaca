# ADR 0017 — The mailer shares the runtime with requests (R12-03)

Status: **proposed**

## What the code does today

`mailer::spawn` runs one delivery loop **inside the server process** (`main.rs:152`). Per tick it
claims up to `BATCH = 20` rows per connector, visits tenants in a `JoinSet`, and bounds the tick
with `TICK_BUDGET = 5s` — a budget for *starting* visits, not for finishing them: a visit already
running finishes within `DELIVERY_TIMEOUT` regardless of the budget.

Every delivery is `async`, so it runs on the **same executor** as the request handlers. That is the
whole question R12-03 asks: a sweep over hundreds of connectors cannot be *scheduled away* from the
hot path — it can only be made cheap, or moved to another process.

## What the acceptance actually requires

*400 连接器租户 sweep 不扰动热路径.* Read literally, it is a **measurement**, not an architecture:
the hot path's latency during a sweep must stay within an agreed bound of its latency without one.

Three outcomes are possible, and only measurement chooses between them:

1. the sweep is invisible (delivery is I/O-bound and yields) → nothing to change; the acceptance is
   already met and should be written down as met;
2. the sweep adds bounded tail latency → keep the process and bound it (`BATCH`, concurrency cap);
3. the sweep disturbs p50 → the loop must leave the process, which is the ADR's original proposal.

**Writing the separate process first would mean skipping the question.** The cost of the wrong
answer is permanent: a second deployable, a second configuration surface, and a queue contract
that must stay compatible.

## How it will be measured

1. Baseline: `GET /v1/clients/{id}` at concurrency 8 for 10 s, no pending mail.
2. Load: the same, while the outbox holds enough rows across enough connectors that a tick runs to
   its budget.
3. Compare p50 and p95. Report **both** numbers, including the case where they are equal.

Case 1 is not a failed experiment — it is the result that says the architecture change is
unnecessary, and it is the cheapest possible outcome.

## What this ADR does not decide

Whether the mailer should be a separate deployable for **operational** reasons (independent
scaling, blast radius, restart granularity). Those arguments stand on their own and are not
measured here.
