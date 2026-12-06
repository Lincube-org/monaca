#!/usr/bin/env node
/**
 * The passkey round trip: register one, sign out, sign in with it.
 *
 *   CDP_PORT=9334 node scripts/probes/passkey-flow.mjs
 *
 * A passkey that registers but cannot authenticate is worse than none: the account looks protected
 * and the only way in is the password it was supposed to replace. This drives the whole ceremony in
 * a real browser with a CDP virtual authenticator.
 *
 * Two rules, both learned the hard way:
 *  - the authenticator lives only as long as this CDP session, so every step is in one connection;
 *  - a passkey registered through it is dead once the session ends, so this removes the credential
 *    again before it exits.
 */
const PORT = process.env.CDP_PORT ?? "9222";
const BASE = process.env.CONSOLE_URL ?? "https://logto.lincube.top";
const AUTH = process.env.AUTH_UI_URL ?? "https://auth.lincube.top";
const EMAIL = process.env.EMAIL ?? "demo@demo.localhost";
const PASSWORD = process.env.PASSWORD ?? "Testpass";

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

let pass = 0;
let fail = 0;
const ok = (m) => { pass += 1; console.log("PASS " + m); };
const no = (m) => { fail += 1; console.log("FAIL " + m); };

await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await send("WebAuthn.enable", { enableUI: false });
const added = await send("WebAuthn.addVirtualAuthenticator", { options: {
  protocol: "ctap2", transport: "usb", hasResidentKey: true,
  hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
const authenticatorId = added.result?.authenticatorId;
authenticatorId ? ok("the virtual authenticator is attached") : no("no authenticator");

// 1. Password sign-in.
await send("Network.clearBrowserCookies", {});
await send("Page.navigate", { url: BASE + "/bff/login" });
await sleep(6500);
for (let i = 0; i < 40; i++) {
  if (await ev("!!document.querySelector('input[type=\"password\"]')")) break;
  await sleep(500);
}
await ev(`(() => {
  const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value'); d.set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
  const e = document.querySelector('input[autocomplete="username"]');
  const p = document.querySelector('input[type="password"]');
  if (e && p) { set(e, ${JSON.stringify(EMAIL)}); set(p, ${JSON.stringify(PASSWORD)}); }
})()`);
await sleep(600);
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => x.type === 'submit'); b && b.click(); })()");
for (let i = 0; i < 60; i++) { if ((await ev("location.host")) === new URL(BASE).host) break; await sleep(500); }
(await ev("location.host")) === new URL(BASE).host ? ok("signed in with the password") : no("password sign-in failed");

// 2. Register a passkey.
await send("Page.navigate", { url: AUTH + "/account/demo" });
await sleep(4000);
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => /添加通行密钥/.test(x.textContent || '')); if (b) b.click(); })()");
for (let i = 0; i < 25; i++) { await sleep(600); if (await ev("document.body.innerText.includes('通行密钥已添加')")) break; }
(await ev("document.body.innerText.includes('通行密钥已添加')")) ? ok("a passkey is registered") : no("registration did not finish");
const creds = await send("WebAuthn.getCredentials", { authenticatorId });
(creds.result?.credentials || []).length > 0 ? ok("the authenticator holds the credential") : no("no credential on the authenticator");

// 3. A fresh visitor, then passkey sign-in.
await send("Network.clearBrowserCookies", {});
await send("Page.navigate", { url: BASE + "/bff/login" });
await sleep(6500);
const hasButton = await ev("!![...document.querySelectorAll('button')].find(x => /使用通行密钥登录/.test(x.textContent || ''))");
hasButton ? ok("the sign-in page offers the passkey") : no("no passkey button on the sign-in page");
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => /使用通行密钥登录/.test(x.textContent || '')); if (b) b.click(); })()");
for (let i = 0; i < 25; i++) { await sleep(700); if ((await ev("location.host")) === new URL(BASE).host) break; }
(await ev("location.host")) === new URL(BASE).host ? ok("the passkey signs in") : no("passkey sign-in did not reach the console");

// 4. Remove the credential: it cannot outlive this session.
await send("Page.navigate", { url: AUTH + "/account/demo" });
await sleep(4000);
// The button is labelled exactly "移除"; walking up from a container matched nothing, and the
// probe then left a dead credential behind — the one thing this step exists to prevent.
await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => (x.textContent || '').trim() === '移除'); if (b) b.click(); })()");
await sleep(1500);
const left = await ev("document.body.innerText.match(/通行密钥\\s*(\\d+)/)?.[1] ?? '?'");
left === "0" ? ok("the probe removes the passkey it created") : no("passkeys left on the account: " + left);

ws.close();
console.log(`PASS=${pass} FAIL=${fail}`);
process.exit(fail === 0 ? 0 : 1);
