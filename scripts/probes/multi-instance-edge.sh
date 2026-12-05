#!/usr/bin/env bash
# R12-04: one sign-in across two server processes behind a non-sticky edge.
set -uo pipefail
cd /w
export MONACA_ENV=ci MONACA_PUBLIC_BASE_URL=http://127.0.0.1:18081 MONACA_AUTH_UI_URL=http://localhost:5174
export MONACA_CONTROL_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/monaca_control"
export MONACA_ADMIN_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/postgres"
export MONACA_APP_DB_USER=monaca_app MONACA_APP_DB_PASSWORD=monaca_app_e2e
export MONACA_APP_DATABASE_URL="postgres://monaca_app:monaca_app_e2e@monaca-e2e-pg:5432/monaca_control"
export MONACA_DEV_KEK=00000000000000000000000000000000000000000000000000000000000000ff
export MONACA_INTERNAL_SECRET=e2e-internal-secret
export MONACA_BOOTSTRAP_ADMIN_EMAIL=admin@demo.localhost MONACA_BOOTSTRAP_ADMIN_PASSWORD=monaca-dev-password
export MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET=dev-admin-client-secret MONACA_CONSOLE_CLIENT_SECRET=dev-console-client-secret
./monaca-server migrate >/tmp/m.log 2>&1 && ./monaca-server bootstrap >/tmp/b.log 2>&1
MONACA_SERVER_ADDR=127.0.0.1:18081 setsid nohup ./monaca-server serve >/tmp/a.log 2>&1 < /dev/null &
A=$!
MONACA_SERVER_ADDR=127.0.0.1:18082 setsid nohup ./monaca-server serve >/tmp/b2.log 2>&1 < /dev/null &
Bsrv=$!
trap 'kill $A $Bsrv 2>/dev/null || true' EXIT
for i in $(seq 1 40); do curl -sf -m 2 http://127.0.0.1:18081/healthz >/dev/null 2>&1 && curl -sf -m 2 http://127.0.0.1:18082/healthz >/dev/null 2>&1 && break; sleep 1; done
bun run /w/multi-instance-edge.ts