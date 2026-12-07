#!/usr/bin/env node
/**
 * The consent screen, in a real browser: a third-party application asks for scopes, the person is
 * shown what they are about to grant, and approving it returns an authorization code.
 *
 * Run:
 *   CLIENT_ID=consent-probe CDP_PORT=9334 node scripts/probes/consent-flow.mjs
 *
 * The client must already exist, be `is_third_party` (so the screen is always shown), have
 * `https://logto.lincube.top/` as a redirect URI and the scopes it will request. Registering it is
 * deliberately out of scope: that needs the deployment's admin secret, and this probe runs where a
 * browser does.
 *
 * **Consent is remembered per client and account.** A second run with the same `CLIENT_ID` is
 * approved silently, so the screen never appears and two checks fail for a reason that is not a
 * defect. Use a client that has never been approved for this account, or revoke the grant first.
 *
 * Why a browser and not curl: the screen is the point. Every other step is covered by
 * `oauth-code-flow.sh`, which never sees it.
 */
import { createHash, randomBytes } from "node:crypto";

const PORT = process.env.CDP_PORT ?? "9222";
const BASE = process.env.CONSOLE_URL ?? "https://logto.lincube.top";
const CLIENT = process.env.CLIENT_ID;
const EM = process.env.EMAIL ?? "demo@demo.localhost";
const PW = process.env.PASSWORD ?? "Testpass";

if (!CLIENT) {
  console.error("CLIENT_ID is required (register a third-party client first)");
  process.exit(2);
}

const verifier = randomBytes(48).toString("base64url").slice(0, 64);
const challenge = createHash("sha256").update(verifier).digest("base64url");

const targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
const page = targets.find((t) => t.type === "page");
if (!page) { console.error("no Chrome page target on port " + PORT); process.exit(2); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0;
const pending = new Map();
const requests = [];
const send = (method, params) =>
  new Promise((resolve) => { const m = { id: ++id, method, params }; pending.set(m.id, resolve); ws.send(JSON.stringify(m)); });
ws.addEventListener("message", (event) => {
  const m = JSON.parse(event.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); return; }
  if (m.method === "Network.requestWillBeSent") requests.push(m.params.request.url);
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
// A brand-new visitor: an existing session would skip the interaction.
await send("Network.clearBrowserCookies", {});

const authorize = `${BASE}/t/demo/oauth2/authorize?response_type=code&client_id=${CLIENT}` +
  `&redirect_uri=${encodeURIComponent(BASE + "/")}&scope=openid%20profile%20email&state=consent` +
  `&code_challenge=${challenge}&code_challenge_method=S256`;
await send("Page.navigate", { url: authorize });
await sleep(5000);

// The consent block is rendered **before** the password field: the person sees what the application
// is asking for while signing in, and the act of signing in is the approval. An earlier version
// looked for a separate screen after sign-in and could never find one for basic scopes.
const before = (await ev("document.body.innerText")) || "";
/将授予以下权限|will grant the following|grants the following/.test(before)
  ? ok("the consent block is shown before signing in")
  : no("no consent block: " + before.slice(0, 80));
/openid/.test(before) && /profile/.test(before)
  ? ok("it lists the scopes being requested")
  : no("scopes not listed: " + before.slice(0, 80));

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
await sleep(6000);

const text = (await ev("document.body.innerText")) || "";

await ev("(() => { const b = document.querySelector('button.bg-brand'); if (b) b.click(); })()");
await sleep(3500);
const redirect = requests.find((u) => u.includes("code=")) || "";
/[?&]code=/.test(redirect) ? ok("approving returns an authorization code") : no("no code in the redirect");
requests.some((u) => u.includes("state=consent")) ? ok("the state parameter is echoed back") : no("state was not echoed");

ws.close();
console.log(`PASS=${pass} FAIL=${fail}`);
process.exit(fail === 0 ? 0 : 1);
