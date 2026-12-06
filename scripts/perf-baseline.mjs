#!/usr/bin/env node
/**
 * Per-page load time, as a baseline rather than a gate.
 *
 *   CDP_PORT=9334 node scripts/perf-baseline.mjs
 *
 * Time is measured from navigation to "a heading is on screen and no skeleton remains", which is
 * the moment a person would say the page is there. It is deliberately **not** an assertion: on a
 * remote deployment the numbers move with the network, and a red build because the VPN was slow
 * teaches everyone to ignore the check. Compare runs by eye, or diff two outputs.
 *
 * Baseline 2026-12-06 (Shanghai → Hong Kong, 1440×900, warm cache):
 *   delivery 0.33s · resources 0.55s · settings 0.55s · overview 0.79s · rate-limits 0.79s
 *   connectors 0.87s · sso-connectors 0.88s · tenant-roles 0.88s · audit 1.03s · grants 1.10s
 *   applications 1.31s · users 1.31s · agents 1.31s · sign-in-experience 1.33s · members 1.42s
 *   organizations 1.63s · message-templates 1.74s · email-templates 2.20s
 */
const PORT = process.env.CDP_PORT ?? "9222";
const BASE = process.env.CONSOLE_URL ?? "https://logto.lincube.top";
const ROUTES = [
  ["overview", "/"], ["organizations", "/organizations"], ["applications", "/applications"],
  ["resources", "/resources"], ["users", "/users"], ["tenant-roles", "/tenant-roles"],
  ["members", "/members"], ["roles", "/roles"], ["sign-in-experience", "/sign-in-experience"],
  ["rate-limits", "/rate-limits"], ["email-templates", "/email-templates"], ["delivery", "/delivery"],
  ["message-templates", "/message-templates"], ["connectors", "/connectors"],
  ["sso-connectors", "/sso-connectors"], ["webhooks", "/webhooks"], ["agents", "/agents"],
  ["grants", "/grants"], ["audit", "/audit"], ["settings", "/settings"],
];

const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
const page = targets.find((t) => t.type === "page");
if (!page) { console.error("no Chrome page target"); process.exit(2); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0;
const pending = new Map();
const send = (method, params) =>
  new Promise((resolve) => { const m = { id: ++id, method, params }; pending.set(m.id, resolve); ws.send(JSON.stringify(m)); });
ws.addEventListener("message", (event) => {
  const m = JSON.parse(event.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
await new Promise((r) => ws.addEventListener("open", r));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ev = async (expr) => (await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.result?.value;

await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await send("Network.clearBrowserCookies", {});
await send("Page.navigate", { url: BASE + "/" });
await sleep(4500);
for (let i = 0; i < 40; i++) {
  if (await ev("!!document.querySelector('input[type=\"password\"]')")) break;
  await sleep(500);
}
await ev(`(() => {
  const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value'); d.set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
  const e = document.querySelector('input[autocomplete="username"]');
  const p = document.querySelector('input[type="password"]');
  if (e && p) { set(e, "demo@demo.localhost"); set(p, "Testpass"); }
})()`);
await sleep(600);
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => x.type === 'submit'); b && b.click(); })()");
for (let i = 0; i < 60; i++) { if ((await ev("location.host")) === new URL(BASE).host) break; await sleep(500); }

const results = [];
for (const [name, path] of ROUTES) {
  await send("Page.navigate", { url: BASE + path });
  await sleep(400);
  const started = Date.now();
  let elapsed = -1;
  for (let i = 0; i < 150; i++) {
    const ready = await ev("!!document.querySelector('main h1, main h2') && !document.querySelector('.animate-pulse')");
    if (ready) { elapsed = Date.now() - started; break; }
    await sleep(100);
  }
  results.push([name, elapsed]);
  console.log(name.padEnd(20), elapsed >= 0 ? elapsed + "ms" : "TIMEOUT");
  await sleep(300);
}
const worst = results.filter(([, ms]) => ms >= 0).sort((a, b) => b[1] - a[1]).slice(0, 3);
console.log("slowest:", worst.map(([n, ms]) => `${n} ${ms}ms`).join(", "));
ws.close();
