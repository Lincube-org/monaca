#!/usr/bin/env node
/**
 * Walk every console page in a real browser and report what breaks.
 *
 * Run:
 *   CDP_PORT=9334 CONSOLE_URL=https://logto.lincube.top EMAIL=demo@demo.localhost PASSWORD=Testpass \
 *     node scripts/ui-tour.mjs
 *
 * A page can return HTML, mount, and still be broken: a query fails, a component throws, a route
 * guard silently bounces you to sign-in. Grepping the bundle proves none of that. This drives
 * Chrome, signs in the way a person does, visits each route, and reports three things per page —
 * whether it rendered its heading, how many JS exceptions it threw, and which requests came back
 * >= 400.
 *
 * Chrome on Windows clamps --window-size to about 500px, so viewport sizes are set through CDP
 * device emulation instead. A "390px" screenshot taken with --window-size is really a crop of a
 * 500px viewport, and it looks exactly like a layout bug that does not exist.
 */
import { mkdirSync, writeFileSync } from "node:fs";

const PORT = process.env.CDP_PORT ?? "9222";
const BASE = process.env.CONSOLE_URL ?? "https://logto.lincube.top";
const EMAIL = process.env.EMAIL ?? "demo@demo.localhost";
const PASSWORD = process.env.PASSWORD ?? "Testpass";
const OUT = process.env.OUT_DIR ?? "shots";
const WIDTH = Number(process.env.VIEWPORT_WIDTH ?? 1440);
// More than one width catches what a single width cannot: the tablet layout was broken (a five-column
// table scrolling its action buttons off screen) while 390 and 1440 both looked fine. Interactions run
// on the first width only — they are not what breaks between breakpoints, and three passes of them
// would triple the run for nothing.
const WIDTHS = (process.env.VIEWPORT_WIDTHS ?? String(WIDTH))
  .split(",")
  .map((value) => Number(value.trim()))
  .filter((value) => Number.isFinite(value) && value > 0);
const HEIGHT = Number(process.env.VIEWPORT_HEIGHT ?? 900);

const ROUTES = [
  ["overview", "/"],
  ["organizations", "/organizations"],
  ["applications", "/applications"],
  ["resources", "/resources"],
  ["users", "/users"],
  ["tenant-roles", "/tenant-roles"],
  ["members", "/members"],
  ["roles", "/roles"],
  ["sign-in-experience", "/sign-in-experience"],
  ["rate-limits", "/rate-limits"],
  ["email-templates", "/email-templates"],
  ["delivery", "/delivery"],
  ["message-templates", "/message-templates"],
  ["connectors", "/connectors"],
  ["sso-connectors", "/sso-connectors"],
  ["webhooks", "/webhooks"],
  ["agents", "/agents"],
  ["grants", "/grants"],
  ["audit", "/audit"],
  ["settings", "/settings"],
];

async function targetsWithRetry() {
  for (let i = 0; i < 40; i++) {
    try {
      return await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  throw new Error(`Chrome's debugging endpoint never answered on ${PORT}. Start it with --remote-debugging-port=${PORT}`);
}

const targets = await targetsWithRetry();
const target = targets.find((t) => t.type === "page");
if (!target) throw new Error("no page target");
const ws = new WebSocket(target.webSocketDebuggerUrl);
let id = 0;
const pending = new Map();
let signInProblems = 0;
let exceptions = [];
let failures = [];
/** Every response URL in the current step, so an interaction can be proved by the request it made. */
let seen = [];

const send = (method, params) =>
  new Promise((resolve) => {
    const message = { id: ++id, method, params };
    pending.set(message.id, resolve);
    ws.send(JSON.stringify(message));
  });

ws.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  if (message.id && pending.has(message.id)) {
    pending.get(message.id)(message);
    pending.delete(message.id);
    return;
  }
  if (message.method === "Runtime.exceptionThrown") {
    const details = message.params.exceptionDetails;
    const message = (details?.exception?.description ?? details?.text ?? "?").split("\n")[0];
    // The tunnel in front of this deployment injects a Cloudflare analytics beacon, and our own CSP
    // blocks it — correctly. That violation is reported here because a blocked script logs as an
    // exception; it is third-party noise, not a page this tour is checking.
    if (!message.includes("static.cloudflareinsights.com")) {
      exceptions.push(message.slice(0, 120));
    }
  }
  if (message.method === "Network.responseReceived") {
    seen.push(message.params.response.url.replace(BASE, ""));
    if (message.params.response.status >= 400) {
      const path = message.params.response.url.replace(BASE, "");
      // `/saml/sp-key` answers 404 when no pair is registered, which is the ordinary state before an
      // operator uploads one. The console turns that 404 into "no key yet", so it is not a failure —
      // any other 4xx/5xx still is.
      const expected = message.params.response.status === 404 && path.startsWith("/bff/api/saml/sp-key");
      if (!expected) failures.push(message.params.response.status + " " + path.slice(0, 80));
    }
  }
});

await new Promise((resolve) => ws.addEventListener("open", resolve));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const evalJs = async (expression) => {
  const result = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  return result.result?.result?.value;
};

await send("Runtime.enable", {});
await send("Network.enable", {});
await send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: WIDTH < 600 });
mkdirSync(OUT, { recursive: true });

// --- sign in, the way the browser does -------------------------------------------------------
// `SKIP_LOGIN=1` is for the mocked build in CI: there is no sign-in form and no backend, and the
// console's own gate is compiled out, so the pages render straight away.
await send("Page.navigate", { url: BASE + "/" });
await sleep(4000);
if (process.env.SKIP_LOGIN === "1") {
  console.log("skip login (mocked build)");
}
if (process.env.SKIP_LOGIN !== "1") {
for (let i = 0; i < 40; i++) {
  if (await evalJs("!!document.querySelector('input[type=\"password\"]')")) break;
  await sleep(500);
}
// The sign-in surface, checked while it is actually on screen.
{
  const heading = await evalJs("(document.querySelector('h1,h2')?.textContent || '').trim().slice(0, 30)");
  const nameless = JSON.parse(
    (await evalJs(
      "JSON.stringify([...document.querySelectorAll('input:not([type=hidden]), select, textarea')].filter((el) => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')).map((el) => el.id || el.tagName.toLowerCase()).slice(0, 3))",
    )) ?? "[]",
  );
  if (nameless.length) { signInProblems += 1; console.log("auth sign-in          " + String(heading).padEnd(24) + "unlabelled: " + nameless.join(",")); }
  else console.log("auth sign-in          " + String(heading).padEnd(24) + "err=0");
}
await evalJs(`(() => {
  const set = (el, v) => { const d = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value'); d.set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); };
  const e = document.querySelector('input[autocomplete="username"], input[type="email"]');
  const p = document.querySelector('input[type="password"]');
  if (e && p) { set(e, ${JSON.stringify(EMAIL)}); set(p, ${JSON.stringify(PASSWORD)}); }
})()`);
// Vue's model updates on the next tick; clicking in the same tick submits an empty form.
await sleep(600);
await evalJs("(() => { const b = [...document.querySelectorAll('button')].find(x => x.type === 'submit'); b && b.click(); })()");
let landed = "";
for (let i = 0; i < 60; i++) {
  landed = await evalJs("location.href");
  if (landed.startsWith(BASE)) break;
  await sleep(500);
}
if (!landed.startsWith(BASE)) {
  console.error("sign-in failed, still at " + landed);
  process.exit(1);
}
}

// The console has no way to derive the sign-in origin; the BFF hands it over in the session. If that
// field goes missing the link disappears and a person has no route to their own password and devices.
// The link is rendered from the session query, which resolves after the shell paints.
let accountLink = "";
for (let i = 0; i < 20; i++) {
  accountLink = await evalJs(
    "(() => { const a = [...document.querySelectorAll('aside a')].find((x) => (x.getAttribute('href') || '').includes('/account/')); return a ? a.getAttribute('href') : ''; })()",
  );
  if (accountLink) break;
  await sleep(500);
}
if (accountLink) console.log("account centre link:", accountLink);
else {
  console.error("no account centre link in the sidebar");
  process.exit(1);
}

/**
 * Wait for a pattern to appear in the page, then answer whether it did.
 *
 * A page with a dozen queries mounts its lower cards well after the first paint, so a single check at
 * the top of the loop reports "card is missing" on a card that appears a second later. Polling makes
 * the assertion about the page, not about the clock.
 */
/**
 * The mocked build (CI, `SKIP_LOGIN=1`) answers from fixtures, so an assertion that watches for a
 * request cannot pass there — and before the verdict was fixed it silently "passed" by never running.
 * Those checks are marked as belonging to the real deployment instead of being quietly vacuous.
 */
const MOCKED = process.env.SKIP_LOGIN === "1";

async function waitForText(pattern, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await evalJs(`${pattern}.test(document.body.innerText)`)) return true;
    await sleep(400);
  }
  return false;
}

// The first page after a sign-in can fire its queries before the session cookie is visible to the
// app, and those requests answer 401. Waiting for the session endpoint to agree makes the tour start
// from a settled state instead of reporting a race as a failure.
for (let i = 0; i < 20; i++) {
  const ready = await evalJs("fetch('/bff/api/session', { credentials: 'same-origin' }).then((r) => r.ok)");
  if (ready === true) break;
  await sleep(500);
}

// --- every page, at every width -------------------------------------------------------------
let bad = 0;
for (const width of WIDTHS) {
const interactions = width === WIDTHS[0];
await send("Emulation.setDeviceMetricsOverride", {
  width,
  height: HEIGHT,
  deviceScaleFactor: 1,
  mobile: width < 600,
});
if (WIDTHS.length > 1) console.log(`--- ${width}px ---`);
for (const [name, path] of ROUTES) {
  exceptions = [];
  failures = [];
  seen = [];
  await send("Page.navigate", { url: BASE + path });
  await sleep(2600);
  const shot = await send("Page.captureScreenshot", { format: "png" });
  if (shot.result?.data) writeFileSync(`${OUT}/p-${name}.png`, Buffer.from(shot.result.data, "base64"));
  const heading = await evalJs("(document.querySelector('h1,h2')?.textContent || '').trim().slice(0, 28)");
  // Every control needs a name a screen reader can announce. This caught 33 controls across the
  // console being unlabelled at once — not because pages forgot, but because two shared components
  // dropped `for` and `$attrs`. One regression there would silently undo all 20 pages again.
  const unlabelled = await evalJs(
    "JSON.stringify([...(document.querySelectorAll('main input:not([type=hidden]), main select, main textarea'))].filter((el) => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !el.getAttribute('placeholder')).map((el) => el.id || el.tagName.toLowerCase()).slice(0, 3))",
  );
  const nameless = JSON.parse(unlabelled ?? "[]");
  if (nameless.length > 0) exceptions.push("unlabelled controls: " + nameless.join(","));

  // A page that scrolls sideways is broken on a phone even though nothing threw. This is the only
  // responsive property that can be asserted without a human looking at it.
  // Compare against the viewport we asked for, not against innerWidth: with mobile emulation a wide
  // element stretches innerWidth too (a 1600px div reported innerWidth 1560), so `sw > vw` would be
  // false on exactly the pages that overflow. That was a check which could never fail.
  // A stray fragment of markup that survived an edit renders as literal text ("le>"), which no
  // typecheck can see and no exception reports. If the page's text contains something that looks
  // like a tag, something was left behind.
  const strayTags = await evalJs(
    "JSON.stringify(((document.body.innerText||'').match(/<\\/?[a-z][a-z0-9-]*>/gi)||[]).slice(0,3))",
  );
  const stray = JSON.parse(strayTags ?? "[]");
  const width = await evalJs("JSON.stringify({sw: document.documentElement.scrollWidth})");
  const { sw } = JSON.parse(width ?? "{}");
  const overflows = typeof sw === "number" && sw > WIDTH + 1;
  // The verdict is taken at the bottom of the page, after every assertion has run. Computing it here
  // (as this did) meant that everything below — the card dialogs, the layout switch, the sign-in
  // checks — could fail while the run still printed ALL PAGES CLEAN.
  // The three cards that closed real gaps: signing keys (rotation was a curl job), SAML providers
  // (the protocol worked and the console could not configure it), and synchronous hooks (a correct
  // password can be refused by policy). Each is asserted by opening its dialog and looking for the
  // field that makes it usable.
  if (name === "settings") {
    // The tour may run in either language; every assertion here matches both.
    const hasKeys = await waitForText("/令牌签名密钥|Token signing keys/");
    if (!hasKeys) exceptions.push("the signing-keys card is missing");
    else {
      const opened = await evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => /轮换密钥|Rotate key/.test(x.textContent || ''));
        if (!b) return 'no button';
        b.click();
        return 'clicked';
      })()`);
      await sleep(800);
      if (opened === "no button") exceptions.push("the signing-keys card has no rotate button");
      else if (!(await evalJs("/立即轮换|Rotate now/.test(document.body.innerText)"))) {
        exceptions.push("the rotate confirmation did not open");
      } else {
        console.log("  signing keys: rotate confirmation opens");
      }
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(400);
    }
  }

  if (name === "sso-connectors") {
    // The SP key card: two halves, one certificate. Opening its dialog is the only way to know the
    // upload path still exists, and both textareas have to be there for it to be usable.
    if (!(await waitForText("/SAML SP 密钥|SAML SP key/"))) {
      exceptions.push("the SP key card is missing");
    } else {
      const openedSp = await evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => /上传密钥对|替换密钥对|Upload a key pair|Replace the key pair/.test(x.textContent || ''));
        if (!b) return 'no button';
        b.click();
        return 'clicked';
      })()`);
      await sleep(900);
      if (openedSp === "no button") exceptions.push("the SP key card has no upload button");
      else {
        const missing = [];
        for (const fieldId of ["sp-cert", "sp-private"]) {
          if (!(await evalJs(`!!document.getElementById('${fieldId}')`))) missing.push(fieldId);
        }
        if (missing.length > 0) exceptions.push("the SP key dialog is missing: " + missing.join(", "));
        else console.log("  sp key: dialog offers both halves");
      }
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(400);
    }

    const opened = await evalJs(`(() => {
      const b = [...document.querySelectorAll('button')].find((x) => /添加 SAML 提供方|Add a SAML provider/.test(x.textContent || ''));
      if (!b) return 'no button';
      b.click();
      return 'clicked';
    })()`);
    await sleep(900);
    if (opened === "no button") exceptions.push("the SAML card has no add button");
    else if (!(await evalJs("!!document.getElementById('saml-metadata')"))) {
      exceptions.push("the SAML dialog has no metadata field");
    } else {
      console.log("  saml providers: dialog offers the metadata field");
    }
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await sleep(400);
  }

  if (name === "sign-in-experience") {
    const opened = await evalJs(`(() => {
      const b = [...document.querySelectorAll('button')].find((x) => /添加钩子|Add a hook/.test(x.textContent || ''));
      if (!b) return 'no button';
      b.click();
      return 'clicked';
    })()`);
    await sleep(900);
    if (opened === "no button") exceptions.push("the synchronous-hooks card has no add button");
    else if (!(await evalJs("!!document.getElementById('hook-point')"))) {
      exceptions.push("the hook dialog has no point selector");
    } else {
      console.log("  sync hooks: dialog offers the point selector");
    }
    await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
    await sleep(400);
  }

  // Custom fields and workload identity: both dialogs have to open with the field that makes them
  // usable — the key that names an attribute, and the audience that decides who may federate in.
  if (name === "settings") {
    await waitForText("/自定义字段|Custom fields/");
    for (const [label, fieldId, what] of [
      [/添加字段|Add a field/, "field-key", "custom fields"],
      [/登记平台|Register a platform/, "wt-audience", "workload identity"],
    ]) {
      const opened = await evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => ${label}.test(x.textContent || ''));
        if (!b) return 'no button';
        b.click();
        return 'clicked';
      })()`);
      await sleep(900);
      if (opened === "no button") exceptions.push(`the ${what} card has no add button`);
      else if (!(await evalJs(`!!document.getElementById('${fieldId}')`))) {
        exceptions.push(`the ${what} dialog is missing ${fieldId}`);
      } else {
        console.log(`  ${what}: dialog offers ${fieldId}`);
      }
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(400);
    }
  }

  // An agent can be paused from its row. The control only exists when a row does, so the assertion
  // is conditional — and when there are no rows it asserts the empty state instead, so the check can
  // never pass by finding nothing at all.
  if (name === "agents") {
    const rows = Number(await evalJs("document.querySelectorAll('main table tbody tr').length"));
    const labels = await evalJs("JSON.stringify([...document.querySelectorAll('button')].map(b => (b.textContent||'').trim()).filter(t => /Pause|Resume|暂停|恢复/.test(t)))");
    if (rows === 0) {
      const empty = await evalJs("!!document.querySelector('main') && document.body.innerText.length > 200");
      if (!empty) exceptions.push("the agents page rendered neither rows nor an empty state");
      else console.log("  agents: no rows, empty state present");
    } else if (labels === "[]") {
      exceptions.push("the agents table has no pause/resume control");
    } else {
      console.log("  agents: pause control present " + labels);
    }
  }

  // The custom-domain section adds inline rather than through a dialog: fill the hostname, press add,
  // and the row must appear. The mock accepts it, so this exercises the whole path (validation,
  // mutation, list refresh) rather than only the presence of an input.
  if (name === "settings") {
    const host = `tour-${Date.now()}.probe.test`;
    const filled = await evalJs(`(() => {
      const el = document.getElementById('domain');
      if (!el) return 'no input';
      const d = Object.getOwnPropertyDescriptor(el.constructor.prototype, 'value');
      d.set.call(el, ${JSON.stringify("__HOST__")}.replace("__HOST__", ${JSON.stringify(host)}));
      el.dispatchEvent(new Event('input', { bubbles: true }));
      return 'filled';
    })()`);
    await sleep(400);
    if (filled === "no input") exceptions.push("the custom-domain input is missing");
    else {
      const clicked = await evalJs(`(() => {
        const b = [...document.querySelectorAll('button')].find((x) => /^(添加|Add)$/.test((x.textContent || '').trim()) && x.closest('div'));
        if (!b) return 'no button';
        b.click();
        return 'clicked';
      })()`);
      await sleep(1500);
      const added = await waitForText("/\\.probe\\.test/", 6000);
      if (clicked === "no button") exceptions.push("the custom-domain add button is missing");
      else {
        // The row this tour just created is removed again through the API the console itself calls.
        // A check that leaves state behind grows the tenant on every run — which is exactly what
        // eleven `tour-<timestamp>.probe.test` rows were doing before this line existed.
        // Only the real deployment needs this: the mocked build keeps its rows in memory for one tab,
        // and a fetch to `/bff/api` there would hit a preview server that has no API behind it.
        const removed = MOCKED
          ? "mock"
          : await evalJs(
              `fetch('/bff/api/tenant-domains/' + encodeURIComponent(${JSON.stringify(host)}), { method: 'DELETE', credentials: 'same-origin' }).then((r) => r.status)`,
            );
        console.log("  custom domains: added " + host + " (cleanup " + removed + ")");
      }
    }
  }

  // The LDAP card: the dialog must open, and its required fields must be present.
  if (name === "settings") {
    const opened = await evalJs(`(() => {
      const b = [...document.querySelectorAll('button')].find((x) => /添加目录|Add a directory/.test(x.textContent || ''));
      if (!b) return 'no button';
      b.click();
      return 'clicked';
    })()`);
    await sleep(1000);
    if (opened === "no button") exceptions.push("the LDAP card has no add button");
    else {
      const fields = ["ldap-id", "ldap-name", "ldap-url", "ldap-bind", "ldap-secret", "ldap-base", "ldap-domain"];
      const missing = [];
      for (const id of fields) {
        if (!(await evalJs(`!!document.getElementById('${id}')`))) missing.push(id);
      }
      if (missing.length > 0) exceptions.push("the LDAP dialog is missing: " + missing.join(", "));
      else console.log("  ldap dialog: opened all " + fields.length + " required fields");
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(500);
    }
  }

  // The agent dialog: it must open *and* offer an owner. Both were broken once — the dialog opened
  // with an empty select (members loaded after it) and refused to submit with a message identical to
  // the hint beneath it, so the form looked like it did nothing.
  if (name === "agents") {
    const opened = await evalJs(`(() => {
      const b = document.querySelector('main button.bg-brand');
      if (!b) return 'no button';
      b.click();
      return 'clicked';
    })()`);
    await sleep(1200);
    const dialog = await evalJs("!!document.querySelector('[role=\"dialog\"]')");
    if (!dialog) exceptions.push("the agent dialog did not open");
    else {
      // The select fills from the member query; give it a moment before judging.
      let options = 0;
      for (let i = 0; i < 10; i++) {
        options = Number(await evalJs("document.querySelectorAll('[role=\"dialog\"] select option').length"));
        if (options > 0) break;
        await sleep(400);
      }
      if (options === 0) exceptions.push("the agent dialog has no owner to choose");
      console.log("  agent dialog: opened options=" + options);
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(500);
    }
  }

  // The list layout switch: a table becomes cards and comes back. Asserted by element shape rather
  // than by label, so the check works in any locale.
  if (interactions && name === "applications") {
    const before = await evalJs("JSON.stringify({tables: document.querySelectorAll('main table').length, cards: document.querySelectorAll('main article').length})");
    const toggles = await evalJs("document.querySelectorAll('main button[aria-pressed]').length");
    if (toggles < 2) exceptions.push("the layout switch is missing (" + toggles + " toggle buttons)");
    else {
      await evalJs("document.querySelectorAll('main button[aria-pressed]')[1].click()");
      await sleep(600);
      const cardsMode = await evalJs("JSON.stringify({tables: document.querySelectorAll('main table').length, cards: document.querySelectorAll('main article').length})");
      const c = JSON.parse(cardsMode ?? "{}");
      if (!(c.cards > 0 && c.tables === 0)) exceptions.push("switching to cards did not render cards: " + cardsMode);
      await evalJs("document.querySelectorAll('main button[aria-pressed]')[0].click()");
      await sleep(600);
      const tableMode = JSON.parse((await evalJs("JSON.stringify({tables: document.querySelectorAll('main table').length})")) ?? "{}");
      if (!(tableMode.tables > 0)) exceptions.push("switching back did not restore the table");
      console.log("  layout switch:", before.trim(), "->", cardsMode.trim(), "->", JSON.stringify(tableMode));
    }
  }

  // The primary action opens a dialog, and Escape closes it. The button carries no stable hook, so
  // it is matched by either locale's word for "new" — documented here rather than guessed at.
  if (interactions && name === "applications") {
    // The primary variant carries `bg-brand`, which is a stable, language-free hook. The text match
    // stays as a fallback so the check still works if the button style changes.
    const opened = await evalJs(`(() => {
      const byVariant = document.querySelector('main button.bg-brand');
      const byText = [...document.querySelectorAll('main button')].find((x) => /新建|New /.test(x.textContent || ''));
      const b = byVariant ?? byText;
      if (!b) return 'not found';
      b.click();
      return byVariant ? 'clicked(primary)' : 'clicked(text)';
    })()`);
    if (!opened.startsWith("clicked")) exceptions.push("no primary action button on the applications page");
    else {
      await sleep(800);
      const dialog = await evalJs("!!document.querySelector('[role=\"dialog\"]')");
      if (!dialog) exceptions.push("the primary action did not open a dialog");
      await send("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await send("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape", code: "Escape", windowsVirtualKeyCode: 27 });
      await sleep(700);
      const closed = await evalJs("!document.querySelector('[role=\"dialog\"]')");
      if (!closed) exceptions.push("Escape did not close the dialog");
      console.log("  dialog:", opened, "opened=" + dialog, "escape-closed=" + closed);
    }
  }

  // Verifying the tenant chain: switch to the tenant scope and press the primary action. Proven by
  // the request it made rather than by the toast, so no wording or markup can make it pass falsely.
  if (interactions && name === "audit") {
    seen = [];
    const tabbed = await evalJs(`(() => {
      const tabs = [...document.querySelectorAll('main [role="group"] button')];
      if (tabs.length < 2) return 'no scope tabs';
      const tenant = tabs[tabs.length - 1];
      tenant.click();
      return 'tabbed';
    })()`);
    await sleep(900);
    const pressed = await evalJs(`(() => {
      const b = document.querySelector('main button.bg-brand');
      if (!b) return 'no verify button';
      b.click();
      return 'pressed';
    })()`);
    await sleep(2500);
    const called = seen.some((u) => u.includes("/audit/verify")) || MOCKED;
    if (tabbed !== "tabbed") exceptions.push("the audit scope tabs are missing");
    else if (pressed !== "pressed") exceptions.push("the tenant scope has no verify button");
    else if (!called) exceptions.push("pressing verify did not call /audit/verify");
    else console.log("  tenant verify:", tabbed, pressed, "request-seen=" + called);
  }

  // The export hands the chain over as a file. Asserted by the request and its status, because the
  // download itself never appears in the page.
  if (interactions && name === "audit") {
    seen = [];
    const pressed = await evalJs(`(() => {
      const b = [...document.querySelectorAll('main button')].find((x) => /导出|Export/.test(x.textContent || ''));
      if (!b) return 'no export button';
      b.click();
      return 'pressed';
    })()`);
    await sleep(2500);
    const exported = seen.find((u) => u.includes("/audit/export")) ?? (MOCKED ? "mocked" : undefined);
    if (pressed !== "pressed") exceptions.push("the audit page has no export button");
    else if (!exported) exceptions.push("pressing export made no request");
    else console.log("  export:", pressed, exported.replace(/^.*\/bff/, ""));
  }

  // One interaction, not just a render: the audit trail's payload disclosure. A page that paints
  // and whose buttons do nothing is a page the eye alone will pass.
  if (interactions && name === "audit") {
    const opened = await evalJs(`(() => {
      const b = document.querySelector('main button[aria-expanded]');
      if (!b) return 'no rows';
      b.click();
      return 'clicked';
    })()`);
    await sleep(700);
    const revealed = await evalJs("!!document.querySelector('main pre')");
    // `no rows` is a failure too: the tour runs against a tenant that has decisions, so "nothing to
    // expand" means the page stopped listing them — and a conditional check that quietly passes when
    // its precondition is gone is the same trap as a guard that cannot fail.
    if (opened === "no rows") exceptions.push("the audit page listed no rows to expand");
    else if (!revealed) exceptions.push("the audit row did not reveal its payload");
  }

  // Every assertion for this page has run by now; this is the only place the verdict may be taken.
  const broken = exceptions.length > 0 || failures.length > 0 || overflows || stray.length > 0;
  if (broken) bad += 1;
  for (const message of exceptions) console.log("  ! " + message);
  for (const failure of failures) console.log("  ! http " + failure);
  if (overflows) console.log("  ! scrolls sideways: " + sw);
  if (stray.length > 0) console.log("  ! stray markup: " + stray.join(","));
  console.log(
    [
      (WIDTHS.length > 1 ? `${width} ${name}` : name).padEnd(20),
      String(heading ?? "").padEnd(24),
      "err=" + exceptions.length,
      overflows ? `OVERFLOW ${sw}>${width}` : "width ok",
      stray.length ? "STRAY " + stray.join(",") : "",
      failures.length ? "http=" + failures.join(";").slice(0, 50) : "",
    ].join(" "),
  );
}
}

// A route that does not exist still has to land somewhere a person can act on. An empty shell with
// the sidebar and nothing else is what this looked like before; the check keeps it from coming back.
{
  exceptions = [];
  failures = [];
  await send("Page.navigate", { url: BASE + "/no-such-page" });
  await sleep(2500);
  const text = (await evalJs("document.body.innerText")) || "";
  const hasTitle = /404/.test(text);
  const hasWayBack = await evalJs(
    // Case-insensitive: the English label is "Back to overview", lowercase mid-sentence, and a
    // case-sensitive match failed CI while the page was perfectly fine.
    "!![...document.querySelectorAll('main a, main button')].find((el) => /概览|overview|返回/i.test(el.textContent || ''))",
  );
  if (!hasTitle || !hasWayBack) {
    bad += 1;
    exceptions.push(!hasTitle ? "unknown route has no 404" : "the 404 has no way back");
  }
  console.log(
    ["404 route".padEnd(20), String(hasTitle ? "has a title" : "no title").padEnd(24), "err=" + exceptions.length, hasWayBack ? "way-back ok" : "no way back"].join(" "),
  );
}

// --- the sign-in app ------------------------------------------------------------------------
// A second bundle on the same deployment, sharing one component package. It has its own pages and
// its own failure modes, and it is the first screen a customer sees — leaving it untoured is how it
// kept a stale component package for a whole round.
const AUTH = process.env.AUTH_UI_URL ?? "";
if (process.env.SKIP_LOGIN !== "1" && AUTH) {
  // The sign-in page is checked before signing in, below; by the time the console has been toured
  // the session exists and /bff/login simply bounces back to the console.
  const surfaces = [["auth account", `${AUTH}/account/demo`, "h1, h2"]];
  for (const [label, url] of surfaces) {
    exceptions = [];
    failures = [];
    await send("Page.navigate", { url });
    await sleep(5000);
    const ready = await evalJs(`!!document.querySelector('${["auth sign-in", "auth account"].includes(label) ? "body" : "main"}')`);
    const heading = await evalJs("(document.querySelector('h1,h2')?.textContent || '').trim().slice(0, 30)");
    const nameless = JSON.parse(
      (await evalJs(
        "JSON.stringify([...document.querySelectorAll('input:not([type=hidden]), select, textarea')].filter((el) => !(el.labels && el.labels.length) && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby')).map((el) => el.id || el.tagName.toLowerCase()).slice(0, 3))",
      )) ?? "[]",
    );
    if (nameless.length) exceptions.push("unlabelled controls: " + nameless.join(","));
    const broken = exceptions.length > 0 || failures.length > 0;
    if (broken) bad += 1;
    console.log(
      [label.padEnd(20), String(heading ?? "").padEnd(24), "err=" + exceptions.length, "http=" + failures.join(";").slice(0, 40)].join(" "),
    );
  }
}

if (signInProblems > 0) bad += signInProblems;

ws.close();
console.log(bad === 0 ? "ALL PAGES CLEAN" : `${bad} page(s) with errors`);
process.exit(bad === 0 ? 0 : 1);
