# Deploy runbook

Everything here was run against the demo deployment on 2026-12-06. Each step lists what to look at
afterwards, because "the command exited 0" has not been sufficient evidence at any point in this
project's history.

## What runs where

| piece | container | serving |
|---|---|---|
| server (Rust) | `monaca-dev-server-1` | `/t/…`, `/v1/…`, `/healthz` |
| gateway (Bun/Hono BFF) | `monaca-dev-gateway-1` | `/bff/…`, the console's `/bff/api` |
| console + sign-in (static) | nginx | `/opt/monaca/web/{console,auth-ui}` |
| postgres | `monaca-dev-postgres-1` | database `monaca_control`, schema `tenant` |
| mail capture sink | `monaca-smtp-sink` | shares the **server's** network namespace, port 2525 |

`/opt/monaca/.env` pins both images by digest-ish sha: `MONACA_SERVER_IMAGE`, `MONACA_GATEWAY_IMAGE`.
A new image only takes effect after that line changes **and** the service is recreated.

## Deploying a new server image

```bash
cd /opt/monaca
set -a; . ./.env; set +a
NEW=ghcr.io/lincube-org/monaca-server:<sha>          # from the image.yml run's metadata
docker pull "$NEW"
cp .env ".env.bak-$(date +%Y%m%d%H%M)"
sed -i "s|^MONACA_SERVER_IMAGE=.*|MONACA_SERVER_IMAGE=$NEW|" .env
docker exec monaca-dev-postgres-1 pg_dumpall -U monaca > "backups/pre-$NEW-$(date +%Y%m%d%H%M).sql"
docker compose -f compose.dev.yml run --rm -T migrate   # expect exit 0
docker compose -f compose.dev.yml up -d --no-deps server
```

**Then reattach the mail sink** — it held the old container's network namespace and is now an orphan:

```bash
docker rm -f monaca-smtp-sink
docker run -d --name monaca-smtp-sink --network container:monaca-dev-server-1 \
  -v /opt/monaca-dev-e2e:/w -w /w python:3.12-slim python smtp_sink.py
```

Check: `docker ps` shows `(healthy)`, `curl -s -o /dev/null -w '%{http_code}' https://logto.lincube.top/healthz` is 200.

## Deploying the web apps

The console and the sign-in app are **separate bundles that share `packages/ui`**, so a shared
component change means rebuilding both. Building one and deploying it is how the sign-in page ran a
stale component package for a whole round.

```bash
( cd apps/console && bun run build ) && ( cd apps/auth-ui && bun run build )
tar -czf /tmp/web.tgz -C apps/console/dist .
# upload, then on the host:
rm -rf web/console/* && tar -xzf /tmp/web.tgz -C web/console && chown -R root:root web/console
# same for apps/auth-ui/dist → web/auth-ui
```

Check: the `assets/index-*.js` name in `web/console/index.html` changed.

## Gateway

Same shape as the server: pull, pin `MONACA_GATEWAY_IMAGE`, `up -d --no-deps gateway`. The BFF keeps
sessions in memory, so **everyone is signed out** by a gateway restart. That is expected.

## After any deploy

```bash
cd /opt/monaca && bash /opt/monaca-verify/verify-deploy.sh
```

Seventeen suites, one verdict — `DEPLOY VERIFIED: N checks across 17 suites`, where N and the suite
count are summed from the suites at run time, never written here. They cover the console's data path,
a newcomer from created to allowed, a password reset whose code is read out of the delivered mail, the
authorization-code flow and its refusals, an invitation reaching the invited address, what the public
edge must not answer, discovery and CORS, the backups being armed and recent, a client id that is an
https URL, a webhook that actually delivers and signs, a token whose audience is the resource it was
requested for, a message-template override that reaches the delivered mail and can be removed again,
an API key that cannot exceed its access and stops working on rotation, an account merge that
refuses to absorb itself and leaves an audit event, and a bulk import whose dry run changes nothing,
whose replay does not duplicate, and whose export can be re-imported as a no-op — an OIDC single-sign-on round trip against a stub provider, and, last, a rate limit that closes, says
when to come back, and leaves once the override is removed.

For the UI, from a machine with Chrome:

```bash
chrome --headless=new --remote-debugging-port=9334 --user-data-dir=/tmp/p about:blank &
CDP_PORT=9334 AUTH_UI_URL=https://auth.lincube.top node scripts/ui-tour.mjs
```

Twenty console pages plus the sign-in app, with assertions on rendering, JS exceptions, 4xx, unlabelled
controls, horizontal overflow, stray markup, and nine interactions.

## Rolling back

- **Code**: put the previous sha back in `.env` and `up -d --no-deps` again.
- **Database**: `docker exec -i monaca-dev-postgres-1 psql -U monaca -d monaca_control < backups/<file>.sql`
- **Static**: `backups/web-*.tgz` holds previous `web/` trees.

## Backups run on a systemd timer

`/etc/systemd/system/monaca-backup.{service,timer}` run `backup-all.sh` hourly with a 14-day retention.
`Persistent=true` means a machine that was off runs once on the next boot rather than skipping the
window, and `systemctl --failed` shows a broken backup instead of it disappearing into a log.

```bash
systemctl list-timers monaca-backup.timer --no-pager   # armed, next run
systemctl start monaca-backup.service                  # run one now
bash scripts/probes/backups.sh                          # is it armed and recent?
```

**The dumps are on the same host.** That is one disk away from useless in the failure this is meant
to survive; copying the directory off-host is still outstanding.

## A shared component can hide behind Vite's cache

`apps/*/node_modules/.vite` caches pre-bundled dependencies, and a workspace package that is consumed
as source (`@monaca/ui` → `./src/index.ts`) can still be served from that cache after you edit it. The
symptom is maddening: the source is fixed, the build succeeds, the deployed bundle is old — the
sign-in page kept rendering labels without `for` even though `packages/ui/src/.../Label.vue` had been
fixed and redeployed twice.

Whenever a `packages/ui` change does not seem to take effect:

```bash
rm -rf apps/console/node_modules/.vite apps/auth-ui/node_modules/.vite
( cd apps/console && bun run build ) && ( cd apps/auth-ui && bun run build )
```

Verify in the DOM, not in the source: `document.querySelectorAll('label[for]').length` must be
non-zero on a form page.

## Things that bit us

| symptom | cause |
|---|---|
| `Connection refused` in the mailer log | sink orphaned by a server recreate (above) |
| everyone signed out after a deploy | gateway sessions are in memory |
| console renders for signed-out visitors | the gate lives in `apps/console/src/main.ts`; a build without it shows the shell to anyone |
| mail in Chinese for an English user | the sender resolves `locale` from the request; the client must send it |
