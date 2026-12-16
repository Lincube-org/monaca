import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createGateway, type Gateway } from "../src/index.ts";

/**
 * BFF integration against a stub of the Rust server: the whole login → session → API-rewrite
 * path runs against real HTTP, with the server's token endpoint, `/v1/me` and `/v1` echo
 * standing in for `monaca-server`. The native verifier is out of the picture here (no `.node`
 * on this machine, and the BFF does not verify tokens — the server does, on `/v1`).
 */

const PUBLIC = "http://localhost:8080";
const CONSOLE = "http://localhost:5173";

interface Seen {
  method: string;
  path: string;
  search: string;
  authorization: string | null;
  body: string | null;
}

const seen: Seen[] = [];
let meTier: "none" | "read" | "write" | "full" = "none";
/** The orgs `/v1/me` reports; the BFF copies them into the session verbatim. */
let meOrgs: { slug: string; role: string }[] = [{ slug: "acme", role: "owner" }];
let readyzStatus = 200;
let readyzBody: Record<string, string> = { status: "ready", db: "ok" };
let stub: ReturnType<typeof Bun.serve>;
let stubPort = 0;

function fakeJwt(payload: Record<string, unknown>): string {
  const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${encode({ alg: "ES256", typ: "JWT" })}.${encode(payload)}.signature`;
}

beforeAll(() => {
  stub = Bun.serve({
    port: 0,
    fetch: async (request) => {
      const url = new URL(request.url);
      const entry: Seen = {
        method: request.method,
        path: url.pathname,
        search: url.search,
        authorization: request.headers.get("authorization"),
        body: request.method === "GET" || request.method === "HEAD" ? null : await request.text(),
      };
      seen.push(entry);

      // R7-04: the tier `/v1/me` reports, mutable per test; the default is the most restrictive one
      // every other test already expects.
      if (url.pathname === "/v1/me") {
        return Response.json({
          management: meTier,
          roles: [],
          is_tenant_admin: false,
          orgs: meOrgs,
        });
      }
      if (url.pathname === "/v1/locked") {
        return Response.json({ error: "insufficient_scope" }, { status: 403 });
      }

      if (url.pathname === "/t/demo/oauth2/token") {
        const params = new URLSearchParams(entry.body ?? "");
        const refresh = params.get("grant_type") === "refresh_token";
        return Response.json({
          access_token: refresh ? "at-refreshed" : "at-1",
          token_type: "Bearer",
          expires_in: refresh ? 900 : 900,
          refresh_token: "rt-1",
          id_token: fakeJwt({
            iss: "http://localhost:8080/t/demo",
            sub: "acc_00000000000000000000000001",
            aud: "monaca-console",
            tid: "ten_00000000000000000000000001",
            org: "org_00000000000000000000000001",
            email: "admin@demo.localhost",
            iat: 1767225600,
            exp: 1767226500,
          }),
          scope: "openid monaca:admin",
        });
      }
      if (url.pathname === "/t/demo/oauth2/revoke") {
        return new Response(null, { status: 200 });
      }
      if (url.pathname === "/readyz") {
        return Response.json(readyzBody, { status: readyzStatus });
      }
      if (url.pathname.startsWith("/v1/")) {
        return Response.json({ ok: true, path: url.pathname, search: url.search });
      }
      return new Response("stub: not found", { status: 404 });
    },
  });
  stubPort = stub.port ?? 0;
});

afterAll(() => {
  stub.stop(true);
});

function makeGateway(): Gateway {
  return createGateway({
    env: {
      MONACA_SERVER_URL: `http://127.0.0.1:${stubPort}`,
      MONACA_PUBLIC_BASE_URL: PUBLIC,
      MONACA_CONSOLE_URL: CONSOLE,
      MONACA_LOG_LEVEL: "error",
    },
    jwksSync: false,
  });
}

/** Runs the full login: /bff/login → pre-created ticket → /bff/callback → session cookie. */
async function signIn(gateway: Gateway): Promise<{ cookie: string; sessionId: string }> {
  const login = await gateway.app.request(new Request(`${PUBLIC}/bff/login`));
  expect(login.status).toBe(302);
  const location = login.headers.get("location") ?? "";
  expect(location.startsWith(`${PUBLIC}/t/demo/oauth2/authorize?`)).toBe(true);
  const authorize = new URL(location);
  const browserCookie = login.headers.get("set-cookie")?.split(";")[0] ?? "";
  expect(browserCookie.startsWith("monaca_login=")).toBe(true);

  const callback = await gateway.app.request(
    new Request(`${PUBLIC}/bff/callback?code=the-code&state=${encodeURIComponent(authorize.searchParams.get("state") ?? "")}`, {
      headers: { cookie: browserCookie },
    }),
  );
  expect(callback.status).toBe(302);
  expect(callback.headers.get("location")).toBe(CONSOLE);
  expect(callback.headers.get("set-cookie")).toContain("monaca_login=");
  expect(callback.headers.get("set-cookie")).toContain("Max-Age=0");
  const cookie = callback.headers.get("set-cookie") ?? "";
  expect(cookie.startsWith("monaca_session=")).toBe(true);
  expect(cookie).toContain("HttpOnly");
  expect(cookie).toContain("SameSite=Lax");
  expect(cookie).not.toContain("Secure"); // dev
  return { cookie, sessionId: cookie.split(";")[0]?.slice("monaca_session=".length) ?? "" };
}

describe("BFF login (contract §9)", () => {
  test("production constructs shared PostgreSQL sessions and checks readiness on listen", async () => {
    const gateway = createGateway({
      env: {
        MONACA_ENV: "prod",
        MONACA_GATEWAY_DATABASE_URL: "postgres://gateway:secret@localhost/control",
        MONACA_GATEWAY_SESSION_KEY: Buffer.alloc(32, 7).toString("base64url"),
      },
      jwksSync: false,
    });
    expect(gateway.sessions.constructor.name).toBe("PostgresSessionStore");
    await gateway.close();
  });

  test("/bff/login redirects with PKCE, state, nonce and the management resource", async () => {
    const gateway = makeGateway();
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/login`));
    expect(res.status).toBe(302);
    const target = new URL(res.headers.get("location") ?? "");
    expect(target.origin + target.pathname).toBe(`${PUBLIC}/t/demo/oauth2/authorize`);
    const params = target.searchParams;
    expect(params.get("response_type")).toBe("code");
    expect(params.get("client_id")).toBe("monaca-console");
    expect(params.get("redirect_uri")).toBe(`${PUBLIC}/bff/callback`);
    expect(params.get("scope")).toContain("monaca:admin");
    expect(params.get("code_challenge_method")).toBe("S256");
    expect(params.get("code_challenge")).toMatch(/^[A-Za-z0-9-_]{43}$/);
    expect(params.get("state")).toBeTruthy();
    expect(params.get("nonce")).toBeTruthy();
    expect(params.get("resource")).toBe(`${PUBLIC}/v1`);
    expect(params.get("organization")).toBe("acme");
    const loginCookie = res.headers.get("set-cookie") ?? "";
    expect(loginCookie).toMatch(/^monaca_login=[A-Za-z0-9_-]+;/);
    expect(loginCookie).toContain("HttpOnly");
    expect(loginCookie).toContain("SameSite=Lax");
    expect(loginCookie).toContain("Max-Age=600");
    expect(loginCookie).not.toContain("Secure");
  });

  test("a bad state is refused 400 and leaves no session", async () => {
    const gateway = makeGateway();
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/callback?code=x&state=forged`));
    expect(res.status).toBe(400);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_LOGIN_STATE_INVALID");
    expect(gateway.sessions.size).toBe(0);
    expect(res.headers.get("set-cookie")).toContain("monaca_login=");
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  test("missing or wrong browser cookie rejects callback without creating a session", async () => {
    for (const wrongCookie of [undefined, "monaca_login=attacker"] as const) {
      const gateway = makeGateway();
      const login = await gateway.app.request(new Request(`${PUBLIC}/bff/login`));
      const state = new URL(login.headers.get("location") ?? "").searchParams.get("state");
      const request = new Request(`${PUBLIC}/bff/callback?code=x&state=${state}`);
      if (wrongCookie !== undefined) request.headers.set("cookie", wrongCookie);
      const response = await gateway.app.request(request);
      expect(response.status).toBe(400);
      expect((await response.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_LOGIN_STATE_INVALID");
      expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
      expect(gateway.sessions.size).toBe(0);
    }
  });

  test("an authorize error redirects to the console without a session", async () => {
    const gateway = makeGateway();
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/callback?error=access_denied&state=x`));
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(CONSOLE);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
  });

  test("a token-endpoint failure becomes 502", async () => {
    const gateway = makeGateway();
    const ticketCookie = "test-browser-cookie";
    const ticket = await gateway.sessions.createTicket(ticketCookie);
    // No stub route for a different tenant, so the exchange 404s.
    const broken = createGateway({
      env: {
        MONACA_SERVER_URL: `http://127.0.0.1:${stubPort}`,
        MONACA_PUBLIC_BASE_URL: PUBLIC,
        MONACA_CONSOLE_TENANT: "nope",
        MONACA_LOG_LEVEL: "error",
      },
      jwksSync: false,
    });
    void broken;
    const res = await gateway.app.request(
      new Request(`${PUBLIC}/bff/callback?code=c&state=${encodeURIComponent(ticket.state)}`, { headers: { cookie: `monaca_login=${ticketCookie}` } }),
    );
    // The demo tenant exists on the stub, so this succeeds; the 502 path is covered by the
    // tenant mismatch below.
    expect(res.status).toBe(302);

    const brokenCookie = "test-broken-browser";
    const brokenTicket = await broken.sessions.createTicket(brokenCookie);
    const failed = await broken.app.request(
      new Request(`${PUBLIC}/bff/callback?code=c&state=${encodeURIComponent(brokenTicket.state)}`, { headers: { cookie: `monaca_login=${brokenCookie}` } }),
    );
    expect(failed.status).toBe(502);
    expect((await failed.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_TOKEN_EXCHANGE_FAILED");
  });
});

/** A port that was just free: the gateway's dev proxy is only mounted in `listen()`. */
function freePort(): number {
  const probe = Bun.serve({ port: 0, fetch: () => new Response(null) });
  const port = probe.port ?? 0;
  probe.stop(true);
  return port;
}

describe("dev proxy (contract §9)", () => {
  test("/t/{tenant}/mcp/* is forwarded unchanged", async () => {
    const port = freePort();
    const gateway = createGateway({
      env: {
        MONACA_SERVER_URL: `http://127.0.0.1:${stubPort}`,
        MONACA_PUBLIC_BASE_URL: PUBLIC,
        MONACA_CONSOLE_URL: CONSOLE,
        MONACA_DEV_PROXY: "1",
        MONACA_GATEWAY_ADDR: `127.0.0.1:${port}`,
        MONACA_LOG_LEVEL: "error",
      },
      jwksSync: false,
    });
    // The dev proxy is mounted in `listen()` — it has to be last so the module routes win — so this
    // test runs the real listening gateway rather than `app.request`.
    await gateway.listen();
    try {
      seen.length = 0;
      const res = await fetch(`http://127.0.0.1:${port}/t/demo/mcp/x`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer at-1" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      // The stub has no `/t/*` route and answers 404; what matters is that the request arrived with
      // its path, method, credential and body intact rather than being rewritten by the gateway.
      expect(res.status).toBe(404);
      const forwarded = seen.find((entry) => entry.path === "/t/demo/mcp/x");
      expect(forwarded).toBeDefined();
      expect(forwarded?.method).toBe("POST");
      // The MCP data plane authenticates with the caller's own token, so the gateway must not drop it.
      expect(forwarded?.authorization).toBe("Bearer at-1");
      expect(forwarded?.body).toContain("tools/list");
    } finally {
      await gateway.close();
    }
  });
});

describe("BFF session and API rewrite", () => {
  test("sign-in creates a session; /bff/session and /bff/api/session both report it", async () => {
    const gateway = makeGateway();
    const { cookie } = await signIn(gateway);
    expect(gateway.sessions.size).toBe(1);

    for (const path of ["/bff/session", "/bff/api/session"]) {
      const res = await gateway.app.request(new Request(`${PUBLIC}${path}`, { headers: { cookie } }));
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        authenticated: true,
        account_id: "acc_00000000000000000000000001",
        email: "admin@demo.localhost",
        tenant: "demo",
        orgs: [{ slug: "acme", role: "owner" }],
        management: "none",
        roles: [],
        is_tenant_admin: false,
        account_url: "http://localhost:5174/account/demo",
      });
    }

    const anonymous = await gateway.app.request(new Request(`${PUBLIC}/bff/session`));
    expect(await anonymous.json()).toEqual({
      authenticated: false,
      account_id: "",
      email: "",
      tenant: "demo",
      orgs: [],
      management: "none",
      roles: [],
      is_tenant_admin: false,
      // Deployment information, not user information: an anonymous visitor still needs to know
      // where signing in would take them.
      account_url: "http://localhost:5174/account/demo",
    });
  });

  test("two orgs from /v1/me both reach /bff/session (R3)", async () => {
    const gateway = makeGateway();
    const previous = meOrgs;
    meOrgs = [
      { slug: "acme", role: "owner" },
      { slug: "beta", role: "member" },
    ];
    try {
      const { cookie } = await signIn(gateway);
      const res = await gateway.app.request(new Request(`${PUBLIC}/bff/session`, { headers: { cookie } }));
      const body = (await res.json()) as { orgs: { slug: string; role: string }[] };
      expect(body.orgs).toEqual([
        { slug: "acme", role: "owner" },
        { slug: "beta", role: "member" },
      ]);
    } finally {
      meOrgs = previous;
    }
  });

  test("a 403 refreshes the cached tier, so the console converges without signing in again (R7-04)", async () => {
    meTier = "write";
    const gateway = makeGateway();
    const { cookie } = await signIn(gateway);

    const before = await gateway.app.request(new Request(`${PUBLIC}/bff/session`, { headers: { cookie } }));
    const beforeBody = (await before.json()) as { management: string };
    expect(beforeBody.management).toBe("write");

    // The account is demoted upstream; the next write is refused.
    meTier = "read";
    const denied = await gateway.app.request(new Request(`${PUBLIC}/bff/api/locked`, { headers: { cookie } }));
    expect(denied.status).toBe(403);

    const after = await gateway.app.request(new Request(`${PUBLIC}/bff/session`, { headers: { cookie } }));
    const afterBody = (await after.json()) as { management: string };
    expect(afterBody.management).toBe("read");
    meTier = "none";
  });
  test("/bff/api/* is rewritten to /v1/* with the session bearer", async () => {
    const gateway = makeGateway();
    const { cookie } = await signIn(gateway);
    seen.length = 0;

    const res = await gateway.app.request(
      new Request(`${PUBLIC}/bff/api/orgs/acme/agents?limit=50`, { headers: { cookie } }),
    );
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, path: "/v1/orgs/acme/agents", search: "?limit=50" });

    const upstream = seen.at(-1);
    expect(upstream?.path).toBe("/v1/orgs/acme/agents");
    expect(upstream?.authorization).toBe("Bearer at-1");
    expect(upstream?.method).toBe("GET");
  });

  test("a POST body and content-type survive the rewrite", async () => {
    const gateway = makeGateway();
    const { cookie } = await signIn(gateway);
    seen.length = 0;

    const res = await gateway.app.request(
      new Request(`${PUBLIC}/bff/api/orgs/acme/members`, {
        method: "POST",
        headers: { cookie, origin: PUBLIC, "content-type": "application/json" },
        body: JSON.stringify({ account_id: "acc_x", role: "member" }),
      }),
    );
    expect(res.status).toBe(200);
    const upstream = seen.at(-1);
    expect(upstream?.method).toBe("POST");
    expect(JSON.parse(upstream?.body ?? "{}")).toEqual({ account_id: "acc_x", role: "member" });
  });

  test("no session → 401 problem+json; nothing reaches the server", async () => {
    const gateway = makeGateway();
    seen.length = 0;
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/members`));
    expect(res.status).toBe(401);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_UNAUTHENTICATED");
    expect(seen).toHaveLength(0);
  });

  test("a token inside the 30 s refresh window is refreshed first", async () => {
    const gateway = makeGateway();
    const { cookie, sessionId } = await signIn(gateway);
    const session = await gateway.sessions.get(sessionId);
    expect(session).toBeDefined();
    session!.tokens = { accessToken: "at-stale", refreshToken: "rt-1", expiresAt: Date.now() + 5_000 };
    seen.length = 0;

    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/agents`, { headers: { cookie } }));
    expect(res.status).toBe(200);
    const refresh = seen.find((entry) => entry.path === "/t/demo/oauth2/token");
    expect(refresh).toBeDefined();
    const form = new URLSearchParams(refresh?.body ?? "");
    expect(form.get("grant_type")).toBe("refresh_token");
    expect(form.get("refresh_token")).toBe("rt-1");
    expect(seen.at(-1)?.authorization).toBe("Bearer at-refreshed");
  });

  test("concurrent stale requests share one refresh", async () => {
    const gateway = makeGateway();
    const { cookie, sessionId } = await signIn(gateway);
    const session = await gateway.sessions.get(sessionId);
    expect(session).toBeDefined();
    session!.tokens = { accessToken: "at-stale", refreshToken: "rt-1", expiresAt: Date.now() + 5_000 };
    seen.length = 0;
    const [first, second] = await Promise.all([
      gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/agents`, { headers: { cookie } })),
      gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/members`, { headers: { cookie } })),
    ]);
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(seen.filter((entry) => entry.path === "/t/demo/oauth2/token")).toHaveLength(1);
  });

  test("a session with no refresh token cannot slide past expiry → 401", async () => {
    const gateway = makeGateway();
    const { cookie, sessionId } = await signIn(gateway);
    (await gateway.sessions.get(sessionId))!.tokens = { accessToken: "at-stale", expiresAt: Date.now() - 1_000 };
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/members`, { headers: { cookie } }));
    expect(res.status).toBe(401);
    expect((await res.json() as { monaca_error_code: string }).monaca_error_code).toBe("MONACA_UNAUTHENTICATED");
    // The dead session is gone.
    expect(await gateway.sessions.get(sessionId)).toBeUndefined();
  });

  test("/bff/logout clears the session, the cookie, and points at the provider", async () => {
    const gateway = makeGateway();
    const { cookie, sessionId } = await signIn(gateway);
    const res = await gateway.app.request(new Request(`${PUBLIC}/bff/logout`, { method: "POST", headers: { cookie, origin: PUBLIC } }));
    expect(res.status).toBe(200);
    expect(res.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await gateway.sessions.get(sessionId)).toBeUndefined();
    const revoke = seen.find((entry) => entry.path === "/t/demo/oauth2/revoke");
    expect(revoke).toBeDefined();
    expect(new URLSearchParams(revoke?.body ?? "").get("token")).toBe("rt-1");
    // Clearing the gateway session leaves the provider's own cookie in place; the browser has to
    // visit end-session or the next /bff/login completes without asking for a password.
    const body = await res.json() as { logout_url: string };
    expect(body.logout_url).toBe("http://localhost:8080/t/demo/oauth2/end-session?client_id=monaca-console");

    const after = await gateway.app.request(new Request(`${PUBLIC}/bff/session`, { headers: { cookie } }));
    expect((await after.json() as { authenticated: boolean }).authenticated).toBe(false);
  });

  test("cookie-authenticated mutations reject cross-origin requests", async () => {
    const gateway = makeGateway();
    const { cookie } = await signIn(gateway);
    const logout = await gateway.app.request(new Request(`${PUBLIC}/bff/logout`, {
      method: "POST",
      headers: { cookie, origin: "http://evil.example" },
    }));
    expect(logout.status).toBe(403);
    const mutation = await gateway.app.request(new Request(`${PUBLIC}/bff/api/orgs/acme/members`, {
      method: "POST",
      headers: { cookie, origin: "http://evil.example", "content-type": "application/json" },
      body: "{}",
    }));
    expect(mutation.status).toBe(403);
  });
});

describe("gateway surface", () => {
  test("/healthz answers the contract payload without a session", async () => {
    const gateway = makeGateway();
    const res = await gateway.app.request(new Request(`${PUBLIC}/healthz`));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: "ok", service: "monaca-gateway" });
  });

  test("/readyz forwards GET to serverUrl in both devProxy=false and devProxy=true and rejects POST with 405", async () => {
    for (const devProxy of ["0", "1"] as const) {
      const gateway = createGateway({
        env: {
          MONACA_SERVER_URL: `http://127.0.0.1:${stubPort}`,
          MONACA_PUBLIC_BASE_URL: PUBLIC,
          MONACA_CONSOLE_URL: CONSOLE,
          MONACA_GATEWAY_ADDR: "127.0.0.1:0",
          MONACA_DEV_PROXY: devProxy,
          MONACA_LOG_LEVEL: "error",
        },
        jwksSync: false,
      });
      try {
        if (devProxy === "1") await gateway.listen();

        readyzStatus = 200;
        readyzBody = { status: "ready", db: "ok" };
        const okRes = await gateway.app.request(new Request(`${PUBLIC}/readyz`));
        expect(okRes.status).toBe(200);
        expect(await okRes.json()).toEqual({ status: "ready", db: "ok" });

        readyzStatus = 503;
        readyzBody = { status: "unavailable", db: "error" };
        const downRes = await gateway.app.request(new Request(`${PUBLIC}/readyz`));
        expect(downRes.status).toBe(503);
        expect(await downRes.json()).toEqual({ status: "unavailable", db: "error" });

        const postRes = await gateway.app.request(new Request(`${PUBLIC}/readyz`, { method: "POST" }));
        expect(postRes.status).toBe(405);
        expect(postRes.headers.get("allow")).toBe("GET, HEAD");
      } finally {
        readyzStatus = 200;
        readyzBody = { status: "ready", db: "ok" };
        if (devProxy === "1") await gateway.close();
      }
    }
  });

  test("the demo module is mounted and its guard rejects unauthenticated MCP calls", async () => {
    // The module routes only exist after boot, which `listen()` performs (on an ephemeral port).
    const gateway = createGateway({
      env: {
        MONACA_SERVER_URL: `http://127.0.0.1:${stubPort}`,
        MONACA_PUBLIC_BASE_URL: PUBLIC,
        MONACA_GATEWAY_ADDR: "127.0.0.1:0",
        MONACA_LOG_LEVEL: "error",
      },
      jwksSync: false,
    });
    try {
      await gateway.listen();
      const res = await gateway.app.request(
        new Request(`${PUBLIC}/mcp/demo`, {
          method: "POST",
          headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes" } }),
        }),
      );
      // No native verifier on this machine: fail-closed, but authentication is checked first.
      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toBe(
        'Bearer resource_metadata="http://localhost:8080/.well-known/oauth-protected-resource/mcp/demo"',
      );
    } finally {
      await gateway.close();
    }
  });

  test("close() stops the kernel cleanly", async () => {
    const gateway = createGateway({
      env: { MONACA_GATEWAY_ADDR: "127.0.0.1:0", MONACA_LOG_LEVEL: "error" },
      jwksSync: false,
    });
    await gateway.listen();
    expect(gateway.kernel.state).toBe("running");
    await gateway.close();
    expect(gateway.kernel.state).toBe("stopped");
  });
});
