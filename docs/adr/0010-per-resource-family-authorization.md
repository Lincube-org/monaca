# ADR 0010 — Per-resource-family authorization on the management API

Status: **proposed** (R5-03)

## Problem

`/v1` is guarded by three tiers — `read`, `write`, `full` (`ManagementAccess`, `management.rs:290`).
A caller either reaches an entire tier or nothing. There is no way to say "this API key manages
applications but must never touch organizations", short of issuing a `write` token, which is
everything.

That is the known limit the roadmap admits. It matters because the management API is the surface
an operator hands to automation: a CI key that rotates client secrets today can also delete an
organization, and the only defence is that nobody wrote that call yet.

## Decision

Introduce a **resource family** dimension beside the tier. A grant names a family, and a handler
declares which family it belongs to.

| piece | shape |
|---|---|
| grant | `monaca:admin:clients`, `monaca:admin:orgs`, `monaca:admin:audit`, … |
| broad | `monaca:admin` and the `read`/`write`/`full` tiers still grant **every** family |
| check | `authorize_management(state, headers, access, family, allow_archived)` |
| refusal | `insufficient_scope` (403), naming the family, never the caller's other grants |

**The broad tier keeps meaning everything.** Narrowing existing tokens is a breaking change that
would fail closed in production at deploy time; a key that worked before must keep working. Only
new, explicitly narrow grants are narrow.

## Why families and not per-endpoint permissions

Per-endpoint permissions produce a permission matrix that nobody reviews and that drifts from the
routes the first time an endpoint moves. A family is coarse enough to review (one line per family
in the role table) and coarse enough that a mis-assignment is visible in an audit of who can do
what.

## Enforcement point

`authorize_management` (`management.rs:290`) already resolves a principal two ways — roles for a
user token, scopes for an API key — and both must learn the family before any handler changes.
Putting the check anywhere else means two paths to the same decision, and the one that drifts will
be the one without the test.

## Verification plan

1. A key granted only `monaca:admin:clients` reaches `GET /v1/clients` — **200**.
2. The same key reaches `GET /v1/orgs/acme/invitations` — **403**, and the refusal names the
   `orgs` family.
3. A `write`-tier token still reaches both — the broad tier is unchanged.
4. A key with a family that does not exist is refused at mint time, not silently ignored: an
   unknown family that is accepted is a typo that grants nothing and looks like it grants
   something.

Case 2 is the whole requirement; cases 1 and 3 exist because a check that denies everything also
passes case 2.
