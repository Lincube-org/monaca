#!/usr/bin/env node
/**
 * Every path the console calls must exist on the server.
 *
 * This is the check that would have caught `GET /v1/orgs/{org}/agents/{agent}` missing: the console
 * called it after registering a key, the server answered 404, and the UI reported the registration
 * as failed while the key was already stored.
 *
 *   node scripts/check-route-coverage.mjs
 *
 * Only static comparison: it reads `apps/console/src/api/client.ts` and the route surface in
 * `crates/monaca-server/src/routes.rs`. Query strings are stripped, template parameters become `{}`,
 * and `${channel}` is expanded to the channels the connector API actually has.
 */
import { readFileSync } from "node:fs";

const client = readFileSync("apps/console/src/api/client.ts", "utf8");
const routes = readFileSync("crates/monaca-server/src/routes.rs", "utf8");

const shape = (path) =>
  path
    // `${query({ ... })}` contains nested braces, so it has to go first and non-greedily — a
    // brace-blind replacement left fragments like `{}{})}` and reported five false positives.
    .replace(/\$\{query\([\s\S]*?\)\}/g, "")
    .replace(/\$\{[^}]*\}/g, "{}") // remaining template expressions
    .replace(/\{[^}]*\}/g, "{}") // server path parameters
    .replace(/\(.*$/, "")
    .replace(/\?.*$/, "")
    .replace(/\/+$/, "");

// --- what the console calls -------------------------------------------------------------------
const calls = [];
for (const m of client.matchAll(/request<[^>]*>\(\s*`([^`]+)`\s*(?:,\s*\{([^}]*)\})?/g)) {
  const path = m[1];
  const opts = m[2] ?? "";
  const method = /method:\s*"(\w+)"/.exec(opts)?.[1] ?? "GET";
  if (!path.startsWith("/")) continue;
  // Build every concrete path a template can take. Only `channel` is a real alternation today.
  const variants = path.includes("${channel}") ? ["email", "sms"].map((c) => path.replace("${channel}", c)) : [path];
  for (const variant of variants) calls.push([method.toUpperCase(), shape("/v1" + variant)]);
}

// --- what the server serves -------------------------------------------------------------------
const registered = new Set();
for (const m of routes.matchAll(/\(\s*"(\/v1[^"]*)",\s*&\[([^\]]*)\]/g)) {
  for (const meth of m[2].matchAll(/"(\w+)"/g)) registered.add([meth[1].toUpperCase(), shape(m[1])].join(" "));
}

// Methods the gateway adds itself (the console reaches them through /bff).
const gatewayOwned = new Set(["GET /v1/session", "POST /v1/logout"]);

const missing = calls.filter(([method, path]) => {
  const key = method + " " + path;
  return !registered.has(key) && !gatewayOwned.has(key);
});

console.log(`console calls: ${calls.length}   server routes: ${registered.size}   unmatched: ${missing.length}`);
for (const [method, path] of missing) console.log("  " + method + " " + path);
if (missing.length > 0) {
  console.error("::error::the console calls a path the server does not serve");
  process.exit(1);
}
console.log("ROUTE COVERAGE OK");
