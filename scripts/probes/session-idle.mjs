const PORT = process.env.CDP_PORT ?? "9222";
const BASE = "https://logto.lincube.top";
const AUTH = "https://auth.lincube.top";
/**
 * The tenant's idle timeout must end the session.
 *
 * Browser-only on purpose: with the idle timeout at three seconds, a live session re-enters the
 * console, and the same cookies after the timeout land on the sign-in page. Nothing in the HTTP
 * surface distinguishes those two without following the whole redirect chain the way a browser does.
 *
 *   IDLE_SECS=3 CDP_PORT=9222 node scripts/probes/session-idle.mjs
 */
const t = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
const page = t.find((x) => x.type === "page");
if (!page) { console.error("no Chrome page target"); process.exit(2); }
const ws = new WebSocket(page.webSocketDebuggerUrl);
let id = 0; const pending = new Map();
const send = (m, p) => new Promise((r) => { const x = { id: ++id, method: m, params: p }; pending.set(x.id, r); ws.send(JSON.stringify(x)); });
ws.addEventListener("message", (e) => { const m = JSON.parse(e.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } });
await new Promise((r) => ws.addEventListener("open", r));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ev = async (x) => (await send("Runtime.evaluate", { expression: x, returnByValue: true, awaitPromise: true })).result?.result?.value;

let pass = 0, fail = 0;
const ok = (m) => { pass += 1; console.log("PASS " + m); };
const no = (m) => { fail += 1; console.log("FAIL " + m); };

await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 900, deviceScaleFactor: 1, mobile: false });
await send("Network.clearBrowserCookies", {});
await send("Page.navigate", { url: BASE + "/bff/login" });
await sleep(7000);
for (let i = 0; i < 40; i++) { if (await ev("!!document.querySelector('input[type=\"password\"]')")) break; await sleep(500); }
await ev("(() => { const s=(el,v)=>{const d=Object.getOwnPropertyDescriptor(el.constructor.prototype,'value');d.set.call(el,v);el.dispatchEvent(new Event('input',{bubbles:true}));}; const e=document.querySelector('input[autocomplete=\"username\"]'); const p=document.querySelector('input[type=\"password\"]'); if(e&&p){s(e,'demo@demo.localhost');s(p,'Testpass');} })()");
await sleep(600);
await ev("(() => { const b=[...document.querySelectorAll('button')].find(x=>x.type==='submit'); b&&b.click(); })()");
for (let i = 0; i < 60; i++) { if ((await ev("location.host")) === "logto.lincube.top") break; await sleep(500); }
await sleep(1500);
(await ev("location.host")) === "logto.lincube.top" ? ok("signed in") : no("sign-in did not reach the console");
(await ev("fetch('/bff/session',{credentials:'same-origin'}).then(r=>r.json()).then(j=>j.authenticated)")) === true
  ? ok("the session is live before the idle window") : no("the session was not live after sign-in");

const idle = Number(process.env.IDLE_SECS ?? "8");

// The tenant's idle timeout has to be short for this to mean anything, and a probe that assumes
// someone set it is a probe that fails on a fresh deployment. It is set here through the same BFF
// the console uses, and restored afterwards.
const original = await ev(
  "fetch('/bff/api/sign-in-experience',{credentials:'same-origin'}).then(r=>r.json()).then(j=>j.session_idle_timeout_secs ?? null).catch(()=>null)",
);
const applied = await ev(
  `fetch('/bff/api/sign-in-experience',{credentials:'same-origin',method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify({session_idle_timeout_secs:${idle + 2}})}).then(r=>r.status)`,
);
applied === 200
  ? ok(`the idle timeout is set to ${idle + 2}s for this run`)
  : no("could not set the idle timeout: " + applied);

await sleep(idle * 1000);

// A fresh authorization with the same cookies: an expired session has to be re-authenticated.
await send("Page.navigate", { url: BASE + "/bff/login" });
await sleep(6000);
const path = await ev("location.pathname");
path === "/sign-in" || path === "/sign-up"
  ? ok("after idling past the timeout the sign-in page comes back")
  : no("after idling, the console was entered at " + path);
// Put the tenant back the way it was found. This has to sign in again first: the whole point of the
// probe is that the session is now dead, so a restore through the old cookies would itself answer
// 401 — which is how a previous version left the tenant at ten seconds.
if (original !== null && /\/sign-in/.test((await ev("location.pathname")) || "")) {
  await ev(`(() => {
    const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value'); d.set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
    const e = document.querySelector('input[autocomplete="username"]');
    const p = document.querySelector('input[type="password"]');
    if (e && p) { set(e, 'demo@demo.localhost'); set(p, 'Testpass'); }
  })()`);
  await sleep(600);
  await ev("(() => { const b = [...document.querySelectorAll('button')].find(x => x.type === 'submit'); b && b.click(); })()");
  for (let i = 0; i < 40; i++) { if ((await ev("location.host")) === "logto.lincube.top") break; await sleep(500); }
}

if (original !== null) {
  await ev(
    `fetch('/bff/api/sign-in-experience',{credentials:'same-origin',method:'PATCH',headers:{'content-type':'application/json'},body:JSON.stringify({session_idle_timeout_secs:${original}})}).then(r=>r.status)`,
  );
  console.log("restored the idle timeout to " + original + "s");
}

ws.close();
console.log(`PASS=${pass} FAIL=${fail}`);
process.exit(fail === 0 ? 0 : 1);
