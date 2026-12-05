
// @ts-nocheck — operator script, not shipped code.
//
// These probes run under Bun and are proved by running them, not by the app's typecheck. Bun's own
// types and the DOM lib disagree about `Buffer`/`BufferSource`, and it is not worth teaching the
// shipped tsconfig one dialect of types for a file that never enters a bundle.
const A = "http://127.0.0.1:18081";
const B = "http://127.0.0.1:18082";
const PORT = 18080;

let pass = 0, fail = 0, turn = 0;
const served: string[] = [];
const ok = (m: string) => { pass++; console.log("PASS " + m); };
const no = (m: string, d = "") => { fail++; console.log("FAIL " + m + (d ? " :: " + d : "")); };

// A round-robin edge with no stickiness: the whole point is that consecutive requests of one
// sign-in land on different processes.
const edge = Bun.serve({
  port: PORT,
  async fetch(req) {
    const upstream = turn++ % 2 === 0 ? A : B;
    served.push(upstream === A ? "A" : "B");
    const url = new URL(req.url);
    const res = await fetch(upstream + url.pathname + url.search, {
      method: req.method,
      headers: req.headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : await req.text(),
      redirect: "manual",
    });
    const headers = new Headers(res.headers);
    headers.set("x-probe-instance", upstream === A ? "A" : "B");
    return new Response(res.body, { status: res.status, headers });
  },
});

const E = "http://127.0.0.1:" + PORT;
const get = async (path: string, cookie?: string) =>
  fetch(E + path, { redirect: "manual", headers: cookie ? { cookie } : {} });


const basic = Buffer.from("monaca-admin:dev-admin-client-secret").toString("base64");
const adminTok = (await (await fetch(E + "/t/demo/oauth2/token", {
  method: "POST",
  headers: { authorization: "Basic " + basic, "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({ grant_type: "client_credentials", scope: "monaca:admin", resource: "http://127.0.0.1:18081/v1" }),
})).json()) as { access_token?: string };
await fetch(E + "/v1/sign-in-experience", {
  method: "PATCH",
  headers: { authorization: "Bearer " + adminTok.access_token, "content-type": "application/json" },
  body: JSON.stringify({ mfa_enabled: false, mfa_adaptive: false }),
});

const jar = new Map<string, string>();
const remember = (res: Response) => {
  for (const raw of res.headers.getSetCookie?.() ?? []) {
    const [pair] = raw.split(";");
    if (!pair) continue;
    const i = pair.indexOf("=");
    if (i < 0) continue;
    jar.set(pair.slice(0, i).trim(), pair.slice(i + 1));
  }
};
const cookie = () => [...jar.entries()].map(([k, v]) => k + "=" + v).join("; ");

// 1. authorize on one instance, sign in on whichever answers next.
const VERIFIER = "verifierverifierverifierverifierverifierverifier1";
const CHALLENGE = Buffer.from(new Bun.CryptoHasher("sha256").update(VERIFIER).digest()).toString("base64url");
const authUrl = "/t/demo/oauth2/authorize?client_id=monaca-console&redirect_uri=" +
  encodeURIComponent("http://127.0.0.1:18081/bff/callback") +
  "&response_type=code&scope=openid&state=xyz&code_challenge=" + CHALLENGE + "&code_challenge_method=S256";
const auth = await get(authUrl);
remember(auth);
const loc = auth.headers.get("location") ?? "";
const iid = loc.match(/interaction=([^&]+)/)?.[1] ?? "";
if (auth.status === 302 && iid) ok("P: authorize answers on an instance behind the edge"); else no("P: authorize", auth.status + " " + loc);

const signIn = await fetch(E + "/t/demo/interaction/" + iid + "/sign-in", {
  method: "POST",
  redirect: "manual",
  headers: { "content-type": "application/json", cookie: cookie() },
  body: JSON.stringify({ email: "admin@demo.localhost", password: "monaca-dev-password" }),
});
remember(signIn);
const body = await signIn.json() as { redirect_to?: string; code?: string };
const redirect = body.redirect_to ?? "";
const code = new URL(redirect.startsWith("http") ? redirect : E + redirect).searchParams.get("code") ?? "";
if (signIn.status === 200 && code) ok("P: the password signs in across the edge"); else no("P: sign-in", signIn.status + " " + JSON.stringify(body).slice(0, 120));

// 2. exchange the code on whichever instance answers — a code minted by one process, redeemed
//    by another, plus the session cookie that came from the sign-in.
const token = await fetch(E + "/t/demo/oauth2/token", {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded", cookie: cookie() },
  body: new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: "http://127.0.0.1:18081/bff/callback",
    client_id: "monaca-console",
    client_secret: "dev-console-client-secret",
    code_verifier: VERIFIER,
  }),
});
const tok = await token.json() as { access_token?: string };
if (token.status === 200 && tok.access_token) ok("P: the code is redeemed across the edge"); else no("P: token", token.status + " " + JSON.stringify(tok).slice(0, 140));

// 3. use the token against another instance.
const me = await fetch(E + "/t/demo/oauth2/userinfo", { headers: { authorization: "Bearer " + tok.access_token } });
if (me.status === 200) ok("P: the token works on the other instance"); else no("P: /v1/me", String(me.status));

const distinct = new Set(served);
console.log("  upstreams used: " + [...distinct].join(", ") + " over " + served.length + " requests");
if (distinct.size === 2) ok("P: the flow actually crossed both instances"); else no("P: only one instance served the flow");

console.log("PASS=" + pass + " FAIL=" + fail);
edge.stop(true);
process.exit(fail === 0 ? 0 : 1);