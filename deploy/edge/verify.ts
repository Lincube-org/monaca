
const SERVER = "http://127.0.0.1:18081";
const GATEWAY = "http://127.0.0.1:18082";
const EDGE = 18080;

let pass = 0, fail = 0;
const ok = (m: string) => { pass++; console.log("PASS " + m); };
const no = (m: string, d = "") => { fail++; console.log("FAIL " + m + (d ? " :: " + d : "")); };

// A stand-in for the console gateway: the claim under test is the *routing*, not its internals.
const gateway = Bun.serve({ port: 18082, fetch: () => new Response("gateway-ok") });

const PROTOCOL = /^\/(t|oauth2|oauth|\.well-known|v1|healthz|readyz|version)(\/|$)/;
const edge = Bun.serve({
  port: EDGE,
  async fetch(req) {
    const url = new URL(req.url);
    const upstream = PROTOCOL.test(url.pathname) ? SERVER : GATEWAY;
    try {
      const res = await fetch(upstream + url.pathname + url.search, { redirect: "manual", headers: req.headers });
      return new Response(res.body, { status: res.status, headers: res.headers });
    } catch {
      return new Response("upstream down", { status: 502 });
    }
  },
});

const get = async (path: string) => {
  const r = await fetch("http://127.0.0.1:" + EDGE + path, { redirect: "manual" });
  return { status: r.status, body: await r.text() };
};

const authz = "/t/demo/oauth2/authorize?client_id=monaca-console&redirect_uri=http%3A%2F%2F127.0.0.1%3A18081%2Fbff%2Fcallback&response_type=code&scope=openid&state=x&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256";

console.log("=== both upstreams up ===");
let r = await get(authz);
if (r.status === 302) ok("P: the edge serves the protocol endpoint"); else no("P: authorize via edge", String(r.status));
r = await get("/bff/session");
if (r.status === 200 && r.body === "gateway-ok") ok("P: the edge serves the console"); else no("P: bff via edge", String(r.status));

console.log("=== gateway stopped ===");
gateway.stop(true);
await Bun.sleep(200);
r = await get("/bff/session");
if (r.status === 502) ok("N: the console is down (expected)"); else no("N: bff should be unreachable", String(r.status));
r = await get(authz);
if (r.status === 302) ok("P: sign-in still works without the gateway"); else no("P: authorize died with the gateway", String(r.status));

console.log("PASS=" + pass + " FAIL=" + fail);
edge.stop(true);
process.exit(fail === 0 ? 0 : 1);