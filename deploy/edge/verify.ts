
const SERVER = "http://127.0.0.1:18081";
const GATEWAY = "http://127.0.0.1:18082";
const EDGE = 18080;
const METADATA = "/.well-known/oauth-protected-resource/mcp/demo";

let pass = 0, fail = 0;
const ok = (m: string) => { pass++; console.log("PASS " + m); };
const no = (m: string, d = "") => { fail++; console.log("FAIL " + m + (d ? " :: " + d : "")); };

// Keep these checks static and dependency-free: CI catches an edge/config drift without nginx.
const nginx = await Bun.file(new URL("./nginx.conf", import.meta.url)).text();
const staticCheck = (condition: boolean, message: string) => {
  if (condition) ok("S: " + message); else no("S: " + message);
};
staticCheck(/upstream monaca_server\s*\{[\s\S]*?server server:8081;/.test(nginx), "Rust upstream is server:8081");
staticCheck(/upstream monaca_gateway\s*\{[\s\S]*?server gateway:8080;/.test(nginx), "gateway upstream is gateway:8080");
const metadataAt = nginx.indexOf("location = /.well-known/oauth-protected-resource/mcp/demo");
const protocolAt = nginx.indexOf("location ~ ^/(t|oauth2|oauth|\\.well-known|v1|healthz|readyz|version)/?");
staticCheck(metadataAt >= 0, "MCP metadata has an exact location");
staticCheck(metadataAt >= 0 && protocolAt > metadataAt, "exact metadata location precedes protocol regex");
staticCheck(metadataAt >= 0 && /proxy_pass http:\/\/monaca_gateway;/.test(nginx.slice(metadataAt, metadataAt + 400)), "MCP metadata routes to gateway");
staticCheck(protocolAt >= 0, "protocol regex escapes the well-known dot");
for (const location of ["/bff/", "/auth/"]) {
  const at = nginx.indexOf(`location ${location}`);
  staticCheck(at >= 0 && /proxy_pass http:\/\/monaca_gateway;/.test(nginx.slice(at, at + 300)), `${location} routes to gateway`);
}
const rootAt = nginx.indexOf("location / {");
staticCheck(rootAt >= 0 && /proxy_pass http:\/\/monaca_gateway;/.test(nginx.slice(rootAt, rootAt + 300)), "/ routes to gateway");
staticCheck(nginx.includes("proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;"), "forwarded client headers are preserved");

// Stand-ins exercise failure isolation and the special metadata route. The server is deliberately
// not a gateway: a real protocol response proves the path was selected independently.
const server = Bun.serve({ port: 18081, fetch: (req) => {
  const path = new URL(req.url).pathname;
  return path === METADATA ? new Response("wrong-upstream", { status: 500 }) : new Response(null, { status: 302 });
} });
const gateway = Bun.serve({ port: 18082, fetch: (req) => {
  const path = new URL(req.url).pathname;
  return new Response(path === METADATA ? "metadata-ok" : "gateway-ok");
} });

const PROTOCOL = /^\/(t|oauth2|oauth|\.well-known|v1|healthz|readyz|version)(\/|$)/;
const edge = Bun.serve({
  port: EDGE,
  async fetch(req) {
    const url = new URL(req.url);
    // nginx's exact match wins before the regular-expression locations.
    const upstream = url.pathname === METADATA || !PROTOCOL.test(url.pathname) ? GATEWAY : SERVER;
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
r = await get(METADATA);
if (r.status === 200 && r.body === "metadata-ok") ok("P: MCP metadata uses the gateway"); else no("P: metadata via gateway", `${r.status} ${r.body}`);
r = await get("/bff/session");
if (r.status === 200 && r.body === "gateway-ok") ok("P: the edge serves the console"); else no("P: bff via edge", String(r.status));
r = await get("/auth/");
if (r.status === 200 && r.body === "gateway-ok") ok("P: auth uses the gateway"); else no("P: auth via edge", String(r.status));

console.log("=== gateway stopped ===");
gateway.stop(true);
await Bun.sleep(50);
r = await get("/bff/session");
if (r.status === 502) ok("N: the console is down (expected)"); else no("N: bff should be unreachable", String(r.status));
r = await get(authz);
if (r.status === 302) ok("P: sign-in still works without the gateway"); else no("P: authorize died with the gateway", String(r.status));

console.log("=== server stopped ===");
server.stop(true);
await Bun.sleep(50);
const gatewayAgain = Bun.serve({ port: 18082, fetch: () => new Response("gateway-ok") });
r = await get("/bff/session");
if (r.status === 200) ok("P: the console survives a server outage"); else no("P: bff should survive server outage", String(r.status));
r = await get(authz);
if (r.status === 502) ok("N: protocol is down when the server is down"); else no("N: protocol should be unreachable", String(r.status));

gatewayAgain.stop(true);
edge.stop(true);
console.log("PASS=" + pass + " FAIL=" + fail);
process.exit(fail === 0 ? 0 : 1);