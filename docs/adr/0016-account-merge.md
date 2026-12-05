# ADR 0016 — Account merge (R3-06)

Status: **proposed**

## The shape of the problem

Two accounts exist for one person — the usual cause is a second sign-in method creating a new
account before the first one was linked. A merge must move everything that says *this account did
this* onto the survivor, and must leave nothing that still points at the account being absorbed.

The rows that point at an account, from the schema:

| schema | table | column |
|---|---|---|
| tenant | `account_identifiers` | `account_id` |
| tenant | `credentials` | `account_id` |
| tenant | `sessions` | `account_id` |
| tenant | `auth_codes` | `account_id` |
| tenant | `refresh_tokens` | `account_id` |
| org | `members` | `account_id` (primary key) |
| org | `agents` | `owner_account_id` |
| org | `grants` | `account_id` |

Both schemas live in the same per-tenant database, so a merge is **one transaction** — which is the
only acceptable version, since a half-merged account is an account that can sign in as one person
and act as another.

## What moves, and what does not

**Moves**: identifiers, credentials, org memberships, grants, agent ownership.

**Does not move: sessions.** The absorbed account's sessions are **revoked**, not re-pointed.
A merge is an administrative act about identity, not a silent extension of the authority of
whoever happened to be signed in as the duplicate. Re-pointing them would turn "merge two
accounts" into "take over an active session", which is a different and much worse operation.

**Does not move**: audit rows. History is immutable — an event recorded against the absorbed
account stays attributed to it. The merge itself writes an event naming both ids, so the chain
records the mapping without rewriting the past.

## The negative that defines the feature

**A merge must not bypass email uniqueness.** Two cases:

1. The two accounts have **different** verified addresses → the merge is **refused**. Accepting it
   would mean one account ends up owning two verified addresses, which is exactly the invariant
   `accounts.email` exists to prevent.
2. An identifier on the absorbed account **collides** with one already on the survivor → refused,
   naming the identifier. Silently dropping it would make the person unable to sign in the way
   they used to.

Both refusals happen **before** anything is written.

## Verification plan

1. Merge account B into A: B's identifier and credentials now authenticate as A; B's org
   membership and grants are visible under A.
2. **B's session is refused** after the merge (it was revoked, not moved).
3. A's session still works — the merge did not disturb the survivor.
4. Merging two accounts with different verified addresses → **refused**, nothing written.
5. Merging when an identifier collides → **refused**, and the response names which one.
6. The audit chain still verifies, and contains one merge event naming both ids.

Case 2 is the one that separates a merge from a takeover; case 4 is the one the requirement names.
## Amendment: what the absorbed address can and cannot do

The first draft said carrying the address over as an identifier *is what lets the person still sign
in with the address they used before*. Measurement says otherwise:

`account_by_identifier` (`repo.rs:2855`) resolves an **primary_email** first, then matches
identifiers with `kind = 'username'` — it **never** matches `kind = 'email'` identifiers. So an
email identifier added by a merge is real, is listed, and is **not usable for password sign-in**.

The measured facts after a merge (checked directly in the database): one password credential
remains, and both addresses are present as identifiers. The person signs in with the **survivor's**
address.

The absorbed address is therefore carried for the flows that do read identifiers — account
recovery, future email-code sign-in — and not for password sign-in. Widening the password lookup to
`kind = 'email'` is a change to a security-sensitive path and does not belong in a merge: an
unverified identifier would become a way in.

