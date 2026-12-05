# ADR 0015 — Instance-level authorization (R5-02)

Status: **proposed**

## What exists, and where it stops

Today a token carries `scope` plus a `resource` indicator. `resources.rs` refuses to mint a
non-standard scope that the named resource did not publish, so an application can never receive a
permission the resource owner never defined.

**That is a class of permission, not a decision about a thing.** `tools:write` says *this client may
write tools*; it cannot say *this client may delete this note*. The MCP gateway already answers the
second kind of question for tools, with Cedar (`@cedar-policy/cedar-wasm`) and a per-tool policy.
That is the R5-01 side. Nothing on the identity-server side can answer it for any other resource.

## Decision

Introduce an **authorization decision endpoint** and one **policy shape**, ordered coarse to fine:

```
scope          — cheap, and its refusal is actionable ("get this scope")
resource       — the indicator must name the resource the instance belongs to
instance       — a Cedar policy over (principal, action, resource attributes, context)
```

Each layer can only **narrow** the one before it. No instance policy can grant what the scope
already refused — that ordering is what keeps a compromised policy from being an escalation.

### The request

`POST /v1/authorize/instance`

```json
{ "action": "delete",
  "resource": { "type": "note", "id": "note_01…", "attributes": { "owner": "acc_01…", "private": true } },
  "context": { "ip": "203.0.113.7", "mfa": true } }
```

The caller is the bearer token; the principal is derived from it, never supplied by the body. A
request that could name its own principal is a request that can impersonate.

### The response

`{ "decision": "allow" | "deny", "reason": "…" }` — the reason names the **layer** that decided
(`scope`, `resource`, `policy`), never the policy's internal rule names: an operator needs to know
which knob to turn, not which expression matched.

### Policies

Cedar, the same engine R5-01 uses. Stored per tenant, attached to an **(resource type, action)**
pair. Attributes come from the request body, which means **the decision is only as trustworthy as
the caller's description of the instance** — this endpoint is for a resource *server* that has
already loaded the instance, not for a browser.

## Fail-closed, explicitly

- No policy for that (type, action) → **deny**, and the reason says `no policy`; a missing policy is
  not an allow.
- Policy evaluation error → **deny**. An engine failure must not read as permission.
- Instance attributes absent → **deny**: a policy written against `owner` cannot be satisfied by a
  request that omits it.

## Verification plan

1. A token holding the scope, a resource on the right indicator, and a policy that allows → allow.
2. The same request with the policy removed → **deny** (fail-closed, case 1's control).
3. A token lacking the scope → deny at the **scope** layer, before any policy is read.
4. A policy that would allow is ignored when the resource indicator names another resource.
5. An instance whose attributes are missing → deny, not a default.
6. A malformed policy → deny, and the response does not echo the policy text.

Case 2 and case 6 are the ones that catch a system that looks like it enforces: both are cases
where a real implementation must say no, and a missing implementation says yes.

## Out of scope

Where policies are edited (console) and how they are versioned. This ADR defines the decision, not
the editor.
