# ADR 0011 — Risk-driven step-up authentication

Status: **proposed** (R2-04)

## Problem

`mfa_enabled` is a single tenant switch (`protocol.rs:1029`). When it is on, every password sign-in
pauses for a second factor unless the browser carries a remembered-device cookie. When it is off,
nothing does.

Neither answers the question an operator actually has: *a second factor for people in unusual
circumstances, not for everyone, every day.* Today the only way to get that is to leave MFA off and
hope, or turn it on and train users to click through a prompt that is almost always pointless.

## Decision

Add a third posture beside on and off: **adaptive**. It keeps `mfa_enabled` as the master switch
and adds one tenant setting, `mfa_adaptive`. When it is on, a sign-in is stepped up only if at
least one signal fires.

| signal | read from | why this one |
|---|---|---|
| `unknown_ip` | no prior session for this account from this address | the cheapest signal that exists, and the one users understand |
| `unknown_device` | no valid remembered-device cookie for this account | the second cheapest, and it survives an IP change |

**Deliberately only two.** Every additional signal is another way to lock a legitimate user out, and
a wrong step-up is felt immediately while a missing one is felt later. Two signals that are
individually cheap and jointly cover "new place" and "new machine" is the right starting point;
a scoring model is a later decision, not this one.

## Where it is enforced

At the single gate in `protocol.rs:1029`, not in each grant. A step-up decided at one sign-in path
and not another is a bypass, and the bypass is the path nobody tested. The condition becomes:

```
(mfa_enabled || acr_requires_multi)
  && !satisfied
  && (!mfa_adaptive || risky)
```

`acr_values=2` and the remembered-device cookie keep their current meaning: a relying party asking
for a second factor still gets one regardless of risk, and a remembered browser still skips it.

## Failure direction

If the signal queries fail, the sign-in **steps up** (`risky = true`). Failing open would turn a
database hiccup into a silently weaker authentication event; failing closed costs one unnecessary
prompt and is visible in the audit trail.

## Verification plan

1. Adaptive on, a fresh address and no device cookie → `mfa_required`.
2. Same account, address already seen, remembered device → **signed in without a prompt** — this is
   the requirement's own negative case, and it is the one that proves the feature is worth having.
3. Adaptive off → today's behaviour on both paths (on = always prompt, off = never).
4. Signal lookup failure → step-up rather than a pass.

Case 2 is why this is a separate ADR: an implementation that always prompts passes cases 1 and 3
and fails the only property anybody wants.
