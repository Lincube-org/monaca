#!/usr/bin/env node
/**
 * Signing out, all the way: the gateway session is gone, the provider's session is gone, and the
 * next visit asks for a password instead of silently signing the person back in.
 *
 * Run:
 *   CDP_PORT=9334 node scripts/probes/signout.mjs
 *
 * This exists because "sign out" is a security boundary, not a convenience: anyone who leaves a
 * shared machine depends on it. It was broken once — the console cleared its own cookie, bounced to
 * the sign-in page, and the still-valid SSO session completed the flow without a password.
 */
const PORT = process.env.CDP_PORT ?? "9222";
const BASE = process.env.CONSOLE_URL ?? "https://logto.lincube.top";
const EM = process.env.EMAIL ?? "demo@demo.localhost";
const PW = process.env.PASSWORD ?? "Testpass";

const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
const page = targets.find((t) => t.type === "page");
if (!page) { console.error("no Chrome page target on port " + PORT); process.exit(2); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0;
const pending = new Map();
const send = (method, params) =>
  new Promise((resolve) => { const m = { id: ++id, method, params }; pending.set(m.id, resolve); ws.send(JSON.stringify(m)); });
ws.addEventListener("message", (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
await new Promise((r) => ws.addEventListener("open", r));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ev = async (expr) => (await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.result?.value;

let pass = 0;
let fail = 0;
const ok = (m) => { pass += 1; console.log("PASS " + m); };
const no = (m) => { fail += 1; console.log("FAIL " + m); };

await send("Network.enable", {});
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
  if (e && p) { set(e, ${JSON.stringify(EM)}); set(p, ${JSON.stringify(PW)}); }
})()`);
await sleep(600);
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => x.type === 'submit'); b && b.click(); })()");
for (let i = 0; i < 60; i++) { if ((await ev("location.host")) === new URL(BASE).host) break; await sleep(500); }
(await ev("location.host")) === new URL(BASE).host ? ok("signed in first") : no("could not sign in");

// The shell paints before the session resolves, so the control that carries the address is not
// there on the first frame. Poll for it rather than declaring it missing.
let clicked = "no button";
for (let i = 0; i < 20; i++) {
  clicked = await ev(`(() => {
    const b = [...document.querySelectorAll('aside button')].find((x) => /退出|Sign out/i.test(x.getAttribute('title') || ''));
    if (!b) return 'no button';
    b.click();
    return 'clicked';
  })()`);
  if (clicked === "clicked") break;
  await sleep(500);
}
clicked === "clicked" ? ok("the sign-out control is reachable") : no("no sign-out control in the sidebar");

await sleep(5000);
const afterOut = await ev("location.href");
/oauth2\/end-session/.test(afterOut) ? ok("the browser visits the provider's end-session endpoint") : no("landed on " + afterOut);

await send("Page.navigate", { url: BASE + "/applications" });
await sleep(6000);
const revisit = await ev("location.href");
/sign-in|interaction=/.test(revisit) ? ok("the next visit asks for a password again") : no("silently signed back in at " + revisit);

ws.close();
console.log(`PASS=${pass} FAIL=${fail}`);
process.exit(fail === 0 ? 0 : 1);
