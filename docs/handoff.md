# Handoff

Written at the end of a long stage, for whoever picks this up next.

## Where the ledger stands (verified, not remembered)

```
rows  = 77      # rg '^\| R[0-9]+-[0-9]+ \|' docs/requirements.md | wc -l
done  = 63      # ... | rg -c '已实现'
probes= 14      # ls scripts/probes/*.sh | wc -l
```

**No row is marked partially implemented.** A row says 「已实现」 only when there is a machine-verifiable
probe for it, or when the row's own acceptance is a document rather than a behaviour.

## What the probes are, and why they exist

`scripts/probes/README.md` is the index. Each probe bootstraps a demo tenant against a throwaway
PostgreSQL, starts the server, exercises one requirement and prints PASS/FAIL lines. CI passing is
not evidence: it says the code compiles, not that the behaviour exists.

The probes are written to fail a *fake* implementation, not a broken one — the recurring patterns:

- a system that always answers yes passes every "allows" test;
- a system that never ran the work passes every "did not disturb" measurement;
- a system that never connected passes every "did not connect" assertion.

So the load-bearing assertions are the controls: revoke a grant and expect the edge to vanish;
delete a policy and expect a denial; record a self-check connection before asserting that no
connection was made; measure a baseline before claiming a load had no effect.

## What is still not re-runnable

`scripts/probes/README.md` lists the rows whose verification happened before this directory existed.
Two remain: **R4-03** (SP-signed AuthnRequests) and **R2-04** (adaptive step-up).

For R2-04 the blocker is recorded in `docs/roadmap.md`: in this environment every TOTP code is
rejected, and the section lists seven things that were ruled out with their evidence. Do not
re-derive them; start from the three-step reproduction guide there.

## The one red CI job, and its exact step

`e2e` fails at step 78 of 82 — *"a connector whose IdP requires signed AuthnRequests is refused with
the reason"*. Six consecutive runs on this branch show it, including runs older than the most
recent changes, so it is not a regression from that work. The likely cause is test-order
dependence (an earlier step registering an SP key makes "refuse when no key exists" unreachable).

Start by reading `scripts/e2e/skeleton.ts` around that step, and either delete the key first or
assert the refusal before any key is registered.

## Three things this stage learned the hard way

1. **Confirm the entry point exists before testing its behaviour.** One row cost seven rounds
   because the probe exercised an endpoint that is not the main path; another cost three because
   the URL was not in the router at all.
2. **Every "did not happen" assertion needs a positive control.** A listener that never started and
   a system that never connected produce identical evidence.
3. **One string comparison beats three rounds of reasoning.** A mysterious 404 was settled by
   printing `sha256(token)` next to the stored hash.

## If you have one hour

Fix the e2e step above. It is the only red light on the branch, the cause is almost certainly
ordering, and leaving it red trains everyone to ignore CI.

## The demo tenant was cleaned on 2026-12-06, and the rule that kept it dirty

The console used to open onto other people's test fixtures: `E2E Invitation App`, `Lifecycle holder`,
`Kick Target`, a `mock` social connector wired to loopback, a `*.example.test` custom domain. A
customer's first impression was somebody else's test run.

What was removed: 53 accounts, 10 clients, 1 resource, the mock connector, the loopback SSO provider,
the `.test` domain. What remains is the deployment itself — `demo@` and `admin@`, the `monaca-admin`
and `monaca-console` clients, one organization, and the audit history those runs produced.

**Two rules came out of it.** First: clean up by **run id** (`-mwz…`), not by a list of test names —
a list only covers the tests somebody remembered. Second: a probe's cleanup must **assert** its own
result. The OAuth probe deleted by `client_id` where the API takes the row id, got 400 every time, and
still reported green; three `flow probe` clients had accumulated.

Rollback is `backups/pre-cleanup-202612061839.sql`.

## The demo deployment sends mail through a capture sink

**The sink shares the server container's network namespace, so recreating the server orphan it.**
After any `docker compose up -d server`, mail stops arriving with `Connection refused` and the
outbox retries five times before giving up. Recreate it in the same step:

```bash
docker rm -f monaca-smtp-sink
docker run -d --name monaca-smtp-sink --network container:monaca-dev-server-1 \
  -v /opt/monaca-dev-e2e:/w -w /w python:3.12-slim python smtp_sink.py
```

`forgot password` was unusable on `logto.lincube.top` because no delivery connector was configured:
the outbox queued the message and nothing could deliver it. The demo now has a stand-in SMTP server
so the whole path (outbox → mailer → SMTP) is exercised rather than assumed:

```
docker run -d --name monaca-smtp-sink --network container:monaca-dev-server-1 \
  -v /opt/monaca-dev-e2e:/w -w /w python:3.12-slim python smtp_sink.py
# then PATCH /v1/email-connector { provider: smtp, endpoint: smtp://127.0.0.1:2525, ... }
```

It binds inside the **server container's network namespace** on purpose: the delivery code accepts a
plain `smtp://` endpoint only for loopback, so a sink on the compose network would be refused.
Captured messages land in `/tmp/mailbox` inside that container:

```
docker exec monaca-smtp-sink sh -c 'cat /tmp/mailbox/mail-1.eml'
```

**This is a demo stand-in, not a mail setup.** It accepts every message without TLS or
authentication, stores it in the container's ephemeral filesystem, and dies with the server
container (it shares that namespace). A real deployment needs an actual provider in
`/v1/email-connector` — that is the only change required, because everything above the transport
already worked.

## The audit chain can be verified without us

`docs/audit-verification.md` is written for the recipient of an export, not for us: the rule, a
runnable checker (`scripts/probes/verify-export.mjs`), and — the part that keeps it honest — what the
check does **not** prove (omission and a second chain need an external anchor, not cryptography).

## A `packages/ui` change is not deployed until both apps are

The console and the sign-in app are separate bundles that share one component package. Fixing a
component and rebuilding only the console leaves the other app running the old code — that is how the
sign-in page kept 7 unlabelled inputs after the console's were fixed. Whenever `packages/ui` changes:

```bash
( cd apps/console && bun run build ) && ( cd apps/auth-ui && bun run build )
# then upload both dist/ trees and extract them into /opt/monaca/web/console and /opt/monaca/web/auth-ui
```

## After a deploy, run this

```
bash scripts/probes/verify-deploy.sh
```

It runs five suites and prints one verdict, with the total counted from the suites themselves
rather than written here — a number in prose drifts, and nobody recounts it. The suites: the
console's whole data path through the BFF, a newcomer from created to allowed, a password reset whose
code is read out of the mail the deployment actually sent, the authorization-code flow end to end
(including the two ways it must refuse: a replayed code and a wrong PKCE verifier), and an invitation
reaching the address it names. Copy `scripts/probes/` to the host first; the runner expects its
siblings beside it.

A health check answers "did the process start". This answers "does the product work", which is the
question a deploy is actually judged on.
