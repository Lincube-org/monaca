# ADR 0014 — Audit checkpoints and batched sealing (R6-06)

Status: **proposed**

## The problem, measured from the code

Every audit write takes `SELECT … FROM {schema}.audit_chain_head WHERE singleton FOR UPDATE`
(`repo.rs:7824`) in the same transaction as the business write. That single row is the chain's
serialization point: two concurrent requests in two instances queue behind each other, and the
second one waits for the first one's whole transaction to commit.

The chain is correct because of that lock — the hash of event `n` needs the hash of `n-1`. So the
fix is not to remove the serialization but to **amortize** it.

## Decision

Two additions, independent of each other.

### 1. Batched sealing

A writer does **not** take the head lock for every event. It claims the next `seq` from a batched
allocator (an `UPDATE … SET next_seq = next_seq + N`), writes its event, and the head row is
advanced once per batch by a sealer that:

- reads the batch's events in `seq` order,
- recomputes the running hashes,
- writes the new head,
- and signs a **checkpoint** for the resulting `(org, seq, head_hash)`.

An unbatched write path stays: the sealer is not required for correctness, only for the head row
to advance. A reader that needs the authoritative head can always recompute from the events.

### 2. Checkpoint signing

A checkpoint is a statement — `{org_id, from_seq, through_seq, head_hash, issued_at}` — signed with
an asymmetric key whose public half is published, so a third party can verify the chain exists and
was not rewritten **without** being given the database.

The signing key is **not** the tenant's JWT key: they rotate on different schedules and a checkpoint
must stay verifiable for years. This mirrors the decision in ADR 0012 (an SP key is its own key).

## What must stay true

| property | why it survives |
|---|---|
| `verify_chain` still passes after sealing | a batch is a contiguous `seq` range; the chain is unchanged, only the head row's update timing changed |
| no two events share a `seq` | the allocator is a single `UPDATE … RETURNING`, atomic per row |
| a crash mid-batch cannot lose the chain | events are written before the head advances; an unsealed batch is still a valid prefix, and the sealer is idempotent |
| tampering is still detected | the checkpoint is an *additional* anchor; the existing per-event verification is untouched |

## Verification plan

1. **Sealing does not break verification**: write events, seal, run `verify_chain` — it passes;
   then mutate one stored hash and confirm it fails.
2. **Checkpoint verifies**: check the checkpoint's signature against the published key, and confirm
   it changes when any event inside its range is altered.
3. **Throughput, measured**: N concurrent writers, events/second **before** (head lock per event)
   and **after** (batched). Both numbers reported, not just the improvement.

Case 3 is the one the requirement actually asks for, and it is the one that can embarrass the
design: if batching does not move the number, the ADR is wrong and the lock was not the bottleneck.
## Measurement: the premise is refuted

Both halves were measured on the same instance, the same database, in the same minute.

**Audited writes** (`PATCH /v1/clients/{id}`, one audit event each), 100 requests per level:

| concurrency | elapsed | requests/s |
|---|---|---|
| 1 | 1834 ms | 54.5 |
| 2 | 1001 ms | 99.9 |
| 4 | 506 ms | 197.6 |
| 8 | 345 ms | 278.3 |
| 16 | 316 ms | 303.8 |

**Control: reads** (`GET /v1/clients/{id}`, no audit write at all), 20 requests per worker:

| concurrency | elapsed | requests/s |
|---|---|---|
| 1 | 346 ms | 57.8 |
| 2 | 345 ms | 115.9 |
| 4 | 369 ms | 216.8 |
| 8 | 451 ms | 354.8 |
| 16 | 806 ms | 371.0 |

### What this says

The ceiling is **~300 requests/s for audited writes and ~370 for plain reads**. The audited path is
about 18 % below a path that does no audit work at all, and both flatten at the same place.

**The chain-head lock is therefore not the bottleneck.** Taking it out of the hot path with batched
sealing would buy at most that 18 %, and would buy it at the cost of a correctness argument about
partially sealed batches. The saturation is somewhere else — connection pool, container CPU, or the
database — and that is where a performance change belongs.

### Decision

**Batched sealing is not implemented.** The measurement does not support it, and a design that
proceeds after its own premise was refuted is not a design.

**Checkpoint signing stays on the table.** It was never a performance measure: it exists so a third
party can verify the chain without being given the database. That argument is untouched by any of
the numbers above.

### What would change this decision

A measurement showing the audited path well below the read path as concurrency rises — that is, a
gap that *grows* rather than the constant ~18 %. The probes in `scripts/probes/` are the way to
produce it again.

