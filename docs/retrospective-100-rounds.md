# 100 rounds: what changed, what is proven, what is left

Two days, 236 commits, 150 files. This page is the shape of it — not a changelog, which git
already has, but what an owner needs to know.

## What became true of the product

| area | before | now |
|---|---|---|
| console pages | rendered, unbuilt features | 20 pages, all toured at three widths, with the flows behind them exercised |
| tenant chain | verifiable only from a CLI | `GET /v1/audit/verify` and a button; the export it produces re-verifies independently |
| chain export | endpoint existed, no UI | a button, and `scripts/probes/verify-export.mjs` re-derives the whole chain from the file |
| delivery | failures only in the server log | `GET /v1/delivery/queue` and a console card; "unrouted" is a separate state from "retrying" |
| account security | unreachable from the console | a link, because the BFF hands over the account-centre URL |
| security headers | none | CSP, HSTS, nosniff, frame-ancestors, referrer and permissions policies |
| backups | a script nobody ran | a systemd timer, plus a probe that fails when backups stop |
| restore | never performed | drilled end to end, including `audit verify` against the restored bytes |
| sign-up | worked, in English mail on a Chinese page | the code arrives in the form's language |
| API keys | create and revoke | rotation proven to invalidate the old secret |
| client metadata | refused on every request | the `scope` field is read, so an https `client_id` works |

## Bugs that only using the product could find

1. **Signing out did not sign out.** The console cleared its own cookie and bounced to sign-in; the
   still-valid SSO session completed the flow silently. Fixed by ending the session at the provider.
2. **Key registration reported failure while storing the key**, because the console then read a detail
   route the server did not have.
3. **Agent creation refused in silence**: the owner select never filled when the member list arrived
   late, and the error message was the same sentence as the hint below it.
4. **Every form control was unlabelled**: 52 `<label>`s, none with `for`, because two shared
   components dropped the attribute.
5. **A whole console page rendered as text**: a codemod left `le>` after a closing tag.
6. **Metadata clients could never authorize**: the document's `scope` was parsed away.

## What is proven, and by what

```
deploy verification   14 suites, 133 checks   bash scripts/probes/verify-deploy.sh
UI                    20 pages × 3 widths     node scripts/ui-tour.mjs
browser flows         passkey, consent, sign-out, 404, account centre
CI                    4 gates + 2 guards       rust.yml, web.yml
requirements          65/77 with a decision register
```

The guards are the part worth keeping: doc numbers must match what they count, every console path must
exist on the server, no stray markup, i18n coverage, and a UI tour that fails on unlabelled controls
or sideways scroll.

## What is left

Twelve requirement rows. None is blocked by missing code; each is a decision or an infrastructure
target — `docs/open-decisions.md` states each one as a question with a recommendation and what starts
the moment it is answered.

## The lessons worth carrying

1. **A check that cannot fail is worse than no check.** Five were found and deleted or repaired:
   an overflow test comparing a value to itself, a guard using a tool the runner lacked, an e2e step
   that skipped when its file was missing, a "PASS" line inspecting nothing, and a doc number nobody
   recounted.
2. **A fix that is not deployed is not a fix.** `packages/ui` ships in two bundles; repairing one left
   the other running old code, twice — once behind Vite's dependency cache.
3. **A number in prose drifts.** The ledger header, the suite count and the probe count all drifted
   within days. They are now printed by a script or compared by CI.
4. **Check the thing you think you are checking.** A probe asserting "the sign-in page" ran after
   sign-in; a 302 that looked like a pass was an error redirect. Read the location, not the status.
