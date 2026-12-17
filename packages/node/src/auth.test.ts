import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { SignJWT, exportJWK, generateKeyPair, type JWK } from "jose";
import { createMonacaAuth, MonacaAuth, type MonacaAuth as Auth } from "./auth.ts";
import { resolveConfig } from "./config.ts";
import { OidcProvider } from "./oidc.ts";
import { s256 } from "./pkce.ts";
import { cookieNames } from "./session.ts";
import { safeReturnTo, timingSafeEqual } from "./webutil.ts";

const TENANT = "demo";
const CLIENT_ID = "cli_01h455vb4pex5vsknk084sn02q";
const REDIRECT_URI = "http://app.localhost/auth/callback";
const SESSION_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef";

// ---------------------------------------------------------------------------------------------
// A fake identity provider.
//
// A real HTTP server with a real ES256 key, not a stubbed `fetch`: the adapter's entire job is the
// wire exchange, and a stub would let a wrong content type, a missing form field or an unverified
// signature pass unnoticed.
// ---------------------------------------------------------------------------------------------

interface IssuedCode {
  code: string;
  nonce: string;
  codeChallenge: string;
  redirectUri: string;
}

type TokenBehaviour = "ok" | "500" | "no_id_token" | "alg_none";

class FakeIdp {
  server!: ReturnType<typeof Bun.serve>;
  private privateKey!: CryptoKey;
  private jwk!: JWK;
  private redeemable = new Map<string, IssuedCode>();
  /** The nonce of the most recently authorized flow, echoed on refresh like the real server. */
  private lastNonce = "";

  tokenBehaviour: TokenBehaviour = "ok";
  refreshBehaviour: "ok" | "400" = "ok";
  discoveryIssuerOverride: string | null = null;
  readonly mintOverrides: Partial<{
    nonce: string;
    audience: string;
    issuer: string;
    expiresIn: number;
    signWith: CryptoKey;
  }> = {};
  readonly seen: { authorize: URL[]; token: Record<string, string>[] } = {
    authorize: [],
    token: [],
  };

  get baseUrl(): string {
    return `http://127.0.0.1:${this.server.port}`;
  }

  get issuer(): string {
    return `${this.baseUrl}/t/${TENANT}`;
  }

  async start(): Promise<void> {
    const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
    this.privateKey = privateKey;
    this.jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256", use: "sig" };

    this.server = Bun.serve({
      port: 0,
      fetch: async (request: Request) => {
        const url = new URL(request.url);
        if (url.pathname === `/t/${TENANT}/.well-known/openid-configuration`) {
          return Response.json({
            issuer: this.discoveryIssuerOverride ?? this.issuer,
            authorization_endpoint: `${this.issuer}/oauth2/authorize`,
            token_endpoint: `${this.issuer}/oauth2/token`,
            jwks_uri: `${this.issuer}/.well-known/jwks.json`,
          });
        }
        if (url.pathname === `/t/${TENANT}/.well-known/jwks.json`) {
          return Response.json({ keys: [this.jwk] });
        }
        if (url.pathname === `/t/${TENANT}/oauth2/authorize`) {
          this.seen.authorize.push(url);
          const code = `code_${crypto.randomUUID()}`;
          const nonce = url.searchParams.get("nonce") ?? "";
          this.lastNonce = nonce;
          this.redeemable.set(code, {
            code,
            nonce,
            codeChallenge: url.searchParams.get("code_challenge") ?? "",
            redirectUri: url.searchParams.get("redirect_uri") ?? "",
          });
          const back = new URL(url.searchParams.get("redirect_uri") ?? REDIRECT_URI);
          back.searchParams.set("code", code);
          back.searchParams.set("state", url.searchParams.get("state") ?? "");
          return new Response(null, { status: 302, headers: { location: back.toString() } });
        }
        if (url.pathname === `/t/${TENANT}/oauth2/token` && request.method === "POST") {
          const form = Object.fromEntries(
            (await request.formData()).entries() as Iterable<[string, string]>,
          );
          this.seen.token.push(form);
          return await this.issueToken(form);
        }
        return new Response("not found", { status: 404 });
      },
    });
  }

  async rotateForTest(): Promise<() => void> {
    const previousKey = this.privateKey;
    const previousJwk = this.jwk;
    const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
    this.privateKey = privateKey;
    this.jwk = { ...(await exportJWK(publicKey)), kid: "k2", alg: "ES256", use: "sig" };
    return () => {
      this.privateKey = previousKey;
      this.jwk = previousJwk;
    };
  }

  private async issueToken(form: Record<string, string>): Promise<Response> {
    if (form.grant_type === "refresh_token") {
      if (this.refreshBehaviour === "400") {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }
      return Response.json({
        access_token: "at_refreshed",
        token_type: "Bearer",
        expires_in: 3600,
        id_token: await this.mint(this.lastNonce),
        refresh_token: "rt_rotated",
      });
    }

    if (this.tokenBehaviour === "500") {
      return Response.json({ error: "server_error" }, { status: 500 });
    }

    const issued = this.redeemable.get(form.code ?? "");
    if (issued === undefined) {
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    // Single use, like the real endpoint.
    this.redeemable.delete(issued.code);

    // Verify PKCE the way the server does, so a broken challenge fails here rather than silently.
    if ((await s256(form.code_verifier ?? "")) !== issued.codeChallenge) {
      return Response.json({ error: "invalid_grant", detail: "pkce" }, { status: 400 });
    }
    if (form.redirect_uri !== issued.redirectUri) {
      return Response.json({ error: "invalid_grant", detail: "redirect" }, { status: 400 });
    }

    if (this.tokenBehaviour === "no_id_token") {
      return Response.json({ access_token: "at", token_type: "Bearer", expires_in: 3600 });
    }
    if (this.tokenBehaviour === "alg_none") {
      return Response.json({
        access_token: "at",
        token_type: "Bearer",
        expires_in: 3600,
        id_token: this.unsigned(issued.nonce),
      });
    }
    return Response.json({
      access_token: "at_happy",
      token_type: "Bearer",
      expires_in: 3600,
      id_token: await this.mint(issued.nonce),
      refresh_token: "rt_fake",
    });
  }

  /** Mint an id token. Every default is correct; a test overrides only the field it probes. */
  async mint(nonce: string): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      nonce: this.mintOverrides.nonce ?? nonce,
      email: "user@demo.localhost",
      name: "Demo User",
      tid: "ten_01h455vb4pex5vsknk084sn02q",
      org: "org_01h455vb4pex5vsknk084sn02q",
    })
      .setProtectedHeader({ alg: "ES256", kid: String(this.jwk.kid) })
      .setIssuer(this.mintOverrides.issuer ?? this.issuer)
      .setAudience(this.mintOverrides.audience ?? CLIENT_ID)
      .setSubject("acc_01h455vb4pex5vsknk084sn02q")
      .setIssuedAt(now)
      .setExpirationTime(now + (this.mintOverrides.expiresIn ?? 300))
      .sign(this.mintOverrides.signWith ?? this.privateKey);
  }

  /** An `alg: none` token with otherwise correct claims — the JWS confusion case. */
  private unsigned(nonce: string): string {
    const enc = (value: unknown): string =>
      btoa(JSON.stringify(value)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const now = Math.floor(Date.now() / 1000);
    return [
      enc({ alg: "none", typ: "JWT" }),
      enc({
        iss: this.mintOverrides.issuer ?? this.issuer,
        aud: this.mintOverrides.audience ?? CLIENT_ID,
        sub: "acc_01h455vb4pex5vsknk084sn02q",
        nonce,
        iat: now,
        exp: now + 300,
      }),
      "",
    ].join(".");
  }
}

const idp = new FakeIdp();
let auth: Auth;

beforeAll(async () => {
  await idp.start();
  auth = createMonacaAuth({
    baseUrl: idp.baseUrl,
    tenant: TENANT,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
    sessionSecret: SESSION_SECRET,
  });
});

afterAll(() => {
  idp.server.stop(true);
});

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

/** Every `set-cookie` on a response, in order. */
function setCookies(response: Response): string[] {
  const withList = response.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof withList.getSetCookie === "function") return withList.getSetCookie();
  const combined = response.headers.get("set-cookie");
  return combined === null ? [] : [combined];
}

/** The `name=value` pairs a browser would send next, skipping deletions. */
function cookieHeader(...from: Response[]): string {
  const pairs: string[] = [];
  for (const response of from) {
    for (const raw of setCookies(response)) {
      const first = raw.split(";")[0] ?? "";
      if (first === "" || first.endsWith("=")) continue;
      pairs.push(first);
    }
  }
  return pairs.join("; ");
}

function findCookie(response: Response, name: string): string | undefined {
  return setCookies(response).find((raw) => raw.startsWith(`${name}=`));
}

/** Call the adapter's sign-in and return the raw flow cookie plus the provider URL. */
async function beginFlow(
  adapter: Auth = auth,
  returnTo = "/dashboard",
): Promise<{ flowRaw: string; flow: string; flowValue: string; location: URL }> {
  const response = await adapter.handler(
    new Request(`http://app.localhost/auth/sign-in?returnTo=${encodeURIComponent(returnTo)}`),
  );
  const flowRaw = findCookie(response, cookieNames.flow);
  if (flowRaw === undefined) throw new Error("sign-in set no flow cookie");
  const location = response.headers.get("location");
  if (location === null) throw new Error("sign-in did not redirect");
  const pair = flowRaw.split(";")[0] ?? "";
  return {
    flowRaw,
    flow: pair,
    flowValue: pair.slice(`${cookieNames.flow}=`.length),
    location: new URL(location),
  };
}

/** Drive the fake provider's authorize endpoint and return the callback URL it produces. */
async function authorize(location: URL): Promise<URL> {
  const response = await fetch(location.toString(), { redirect: "manual" });
  const back = response.headers.get("location");
  if (back === null) throw new Error(`authorize did not redirect (${response.status})`);
  return new URL(back);
}

/** Run a whole sign-in and return the callback response. */
async function completeFlow(adapter: Auth = auth): Promise<{ response: Response; cookie: string }> {
  const { flow, location } = await beginFlow(adapter);
  const callbackUrl = await authorize(location);
  const response = await adapter.handler(
    new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
  );
  return { response, cookie: cookieHeader(response) };
}

// ---------------------------------------------------------------------------------------------

describe("configuration", () => {
  test("a session secret shorter than 32 bytes is refused at construction", () => {
    expect(() =>
      createMonacaAuth({
        baseUrl: "http://127.0.0.1:1",
        tenant: TENANT,
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        sessionSecret: "too-short",
      }),
    ).toThrow(/at least 32 bytes/);
  });

  test("a non-absolute redirect URI is refused", () => {
    expect(() =>
      createMonacaAuth({
        baseUrl: "http://127.0.0.1:1",
        tenant: TENANT,
        clientId: CLIENT_ID,
        redirectUri: "/auth/callback",
        sessionSecret: SESSION_SECRET,
      }),
    ).toThrow(/must be absolute/);
  });

  test("a non-http base URL is refused", () => {
    expect(() =>
      createMonacaAuth({
        baseUrl: "file:///tmp",
        tenant: TENANT,
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        sessionSecret: SESSION_SECRET,
      }),
    ).toThrow(/must be http or https/);
  });

  test("openid is added to the scope when the caller omitted it", () => {
    const withoutOpenid = createMonacaAuth({
      baseUrl: "http://127.0.0.1:1",
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
      scope: "profile email",
    });
    expect(withoutOpenid.config.scope).toBe("openid profile email");
  });

  test("Secure follows the base URL protocol", () => {
    expect(auth.config.secureCookies).toBe(false);
    const secure = createMonacaAuth({
      baseUrl: "https://auth.example.com",
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: "https://app.example.com/auth/callback",
      sessionSecret: SESSION_SECRET,
    });
    expect(secure.config.secureCookies).toBe(true);
  });

  test("the tenant endpoints are derived from the slug", () => {
    expect(auth.endpoints.authorize).toBe(`${idp.baseUrl}/t/${TENANT}/oauth2/authorize`);
    expect(auth.endpoints.token).toBe(`${idp.baseUrl}/t/${TENANT}/oauth2/token`);
    expect(auth.endpoints.jwks).toBe(`${idp.baseUrl}/t/${TENANT}/.well-known/jwks.json`);
  });
});

describe("the sign-in redirect", () => {
  test("carries PKCE S256, state and nonce", async () => {
    const { location } = await beginFlow();
    expect(location.searchParams.get("response_type")).toBe("code");
    expect(location.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(location.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    // 32 bytes of SHA-256 output in base64url is always 43 characters.
    expect(location.searchParams.get("code_challenge")).toHaveLength(43);
    expect(location.searchParams.get("state")).not.toBe("");
    expect(location.searchParams.get("nonce")).not.toBe("");
  });

  test("never sends `plain`, which would give up the interception defence", async () => {
    const { location } = await beginFlow();
    expect(location.searchParams.get("code_challenge_method")).not.toBe("plain");
  });

  test("the flow cookie is HttpOnly, Lax, path-scoped and bounded", async () => {
    const { flowRaw } = await beginFlow();
    expect(flowRaw).toContain("HttpOnly");
    // `Lax`, not `Strict`: the provider's callback is a cross-site top-level navigation and
    // `Strict` would strip the cookie from exactly the request that needs it.
    expect(flowRaw).toContain("SameSite=Lax");
    expect(flowRaw).toContain("Path=/");
    expect(flowRaw).toContain("Max-Age=600");
    expect(flowRaw).not.toContain("Secure"); // http:// base URL in this fixture
  });

  test("the flow cookie does not contain the verifier in readable form", async () => {
    const { flowValue } = await beginFlow();
    expect(flowValue).not.toContain("code_verifier");
    expect(flowValue.split(".")).toHaveLength(2);
  });

  test("two flows never share a state", async () => {
    const first = await beginFlow();
    const second = await beginFlow();
    expect(first.location.searchParams.get("state")).not.toBe(
      second.location.searchParams.get("state"),
    );
  });

  test("prompt=none is forwarded for a silent check", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-in?prompt=none"),
    );
    const location = new URL(response.headers.get("location") ?? "");
    expect(location.searchParams.get("prompt")).toBe("none");
  });

  test("an unknown prompt value is dropped rather than forwarded", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-in?prompt=bogus"),
    );
    const location = new URL(response.headers.get("location") ?? "");
    expect(location.searchParams.get("prompt")).toBeNull();
  });
});

describe("the happy path", () => {
  test("callback sets a session cookie and redirects to returnTo", async () => {
    const { flow, location } = await beginFlow(auth, "/dashboard?tab=1");
    const callbackUrl = await authorize(location);
    const response = await auth.handler(
      new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
    );

    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/dashboard?tab=1");

    const session = findCookie(response, cookieNames.session);
    expect(session).toBeDefined();
    expect(session).toContain("HttpOnly");
    expect(session).toContain("SameSite=Lax");

    // The flow cookie is single use: cleared on success so the same state cannot be replayed.
    expect(findCookie(response, cookieNames.flow)).toContain("Max-Age=0");
  });

  test("the session exposes the verified claims", async () => {
    const { cookie } = await completeFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    expect(session).not.toBeNull();
    expect(session?.sub).toBe("acc_01h455vb4pex5vsknk084sn02q");
    expect(session?.claims.email).toBe("user@demo.localhost");
    expect(session?.claims.tid).toBe("ten_01h455vb4pex5vsknk084sn02q");
    expect(session?.accessToken).toBe("at_happy");
    expect(session?.refreshToken).toBe("rt_fake");
    expect(session?.accessTokenExpiresAt).toBeGreaterThan(auth.config.now());
  });

  test("the token exchange sends the verifier, the code and the registered redirect", async () => {
    const before = idp.seen.token.length;
    await completeFlow();
    const form = idp.seen.token[before] ?? {};
    expect(form.grant_type).toBe("authorization_code");
    expect(form.redirect_uri).toBe(REDIRECT_URI);
    expect((form.code_verifier ?? "").length).toBeGreaterThanOrEqual(43);
    // A public client sends no secret; adding one would be client_secret_post for a client that
    // has none, which the server refuses.
    expect(form.client_secret).toBeUndefined();
  });

  test("a confidential client sends its secret in the form", async () => {
    const confidential = createMonacaAuth({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      clientSecret: "s3cret",
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
    });
    const before = idp.seen.token.length;
    await completeFlow(confidential);
    expect(idp.seen.token[before]?.client_secret).toBe("s3cret");
  });

  test("getSessionState reports an unexpired access token", async () => {
    const { cookie } = await completeFlow();
    const state = await auth.getSessionState(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    expect(state?.accessTokenExpired).toBe(false);
    expect(state?.session.sub).toBe("acc_01h455vb4pex5vsknk084sn02q");
  });

  test("no session means null, not an empty object", async () => {
    expect(await auth.getSession(new Request("http://app.localhost/"))).toBeNull();
    expect(await auth.getSessionState(new Request("http://app.localhost/"))).toBeNull();
  });
});

describe("callback refusals", () => {
  test("a missing flow cookie is 400 and sets no session", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/callback?code=abc&state=xyz"),
    );
    expect(response.status).toBe(400);
    expect(((await response.json()) as { type: string }).type).toContain("callback_incomplete");
    expect(findCookie(response, cookieNames.session)).toBeUndefined();
  });

  test("a mismatched state is 400 and clears the flow cookie", async () => {
    const { flow, location } = await beginFlow();
    const callbackUrl = await authorize(location);
    callbackUrl.searchParams.set("state", "forged");

    const response = await auth.handler(
      new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
    );
    expect(response.status).toBe(400);
    const body = (await response.json()) as { type: string; detail: string };
    expect(body.type).toContain("state_mismatch");
    // The response must not confirm which state was expected.
    expect(body.detail).not.toContain("forged");
    expect(findCookie(response, cookieNames.flow)).toContain("Max-Age=0");
    expect(findCookie(response, cookieNames.session)).toBeUndefined();
  });

  test("a state from another flow is refused", async () => {
    const first = await beginFlow();
    const second = await beginFlow();
    const callbackUrl = await authorize(second.location);
    // Present the second flow's state with the first flow's cookie.
    const response = await auth.handler(
      new Request(callbackUrl.toString(), { headers: { cookie: first.flow } }),
    );
    expect(response.status).toBe(400);
    expect(((await response.json()) as { type: string }).type).toContain("state_mismatch");
  });

  test("a replayed callback fails the second time", async () => {
    const { flow, location } = await beginFlow();
    const callbackUrl = await authorize(location);
    const first = await auth.handler(
      new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
    );
    expect(first.status).toBe(303);
    // The provider's code is single use, so a replay cannot mint a second session.
    const second = await auth.handler(
      new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
    );
    expect(second.status).toBe(401);
    expect(findCookie(second, cookieNames.session)).toBeUndefined();
  });

  test("a provider error redirect is 401 and clears the flow cookie", async () => {
    const { flow } = await beginFlow();
    const response = await auth.handler(
      new Request(
        "http://app.localhost/auth/callback?error=access_denied&error_description=user%20said%20no",
        { headers: { cookie: flow } },
      ),
    );
    expect(response.status).toBe(401);
    const body = (await response.json()) as { type: string; provider_error: string };
    expect(body.type).toContain("provider_error");
    expect(body.provider_error).toBe("access_denied");
    expect(findCookie(response, cookieNames.flow)).toContain("Max-Age=0");
  });

  test("a 500 from the token endpoint is 401, never a session", async () => {
    idp.tokenBehaviour = "500";
    try {
      const { flow, location } = await beginFlow();
      const callbackUrl = await authorize(location);
      const response = await auth.handler(
        new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
      );
      expect(response.status).toBe(401);
      expect(findCookie(response, cookieNames.session)).toBeUndefined();
    } finally {
      idp.tokenBehaviour = "ok";
    }
  });

  test("a token response without an id_token is refused", async () => {
    idp.tokenBehaviour = "no_id_token";
    try {
      const { flow, location } = await beginFlow();
      const callbackUrl = await authorize(location);
      const response = await auth.handler(
        new Request(callbackUrl.toString(), { headers: { cookie: flow } }),
      );
      expect(response.status).toBe(401);
      const body = (await response.json()) as { type: string; detail: string };
      expect(body.type).toContain("invalid_id_token");
      expect(body.detail).toContain("openid");
    } finally {
      idp.tokenBehaviour = "ok";
    }
  });

  test("a forged flow cookie is refused", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/callback?code=abc&state=xyz", {
        headers: { cookie: `${cookieNames.flow}=AAAA.BBBB` },
      }),
    );
    expect(response.status).toBe(400);
    expect(findCookie(response, cookieNames.session)).toBeUndefined();
  });
});

describe("id-token verification", () => {
  async function attempt(): Promise<Response> {
    const { flow, location } = await beginFlow();
    const callbackUrl = await authorize(location);
    return auth.handler(new Request(callbackUrl.toString(), { headers: { cookie: flow } }));
  }

  test("a wrong audience is refused", async () => {
    idp.mintOverrides.audience = "cli_someone_else";
    try {
      const response = await attempt();
      expect(response.status).toBe(401);
      expect(((await response.json()) as { type: string }).type).toContain("invalid_id_token");
    } finally {
      idp.mintOverrides.audience = undefined;
    }
  });

  test("a wrong issuer is refused", async () => {
    idp.mintOverrides.issuer = "http://evil.example/t/demo";
    try {
      expect((await attempt()).status).toBe(401);
    } finally {
      idp.mintOverrides.issuer = undefined;
    }
  });

  test("an expired id token is refused", async () => {
    // Far past the five-second clock tolerance.
    idp.mintOverrides.expiresIn = -120;
    try {
      expect((await attempt()).status).toBe(401);
    } finally {
      idp.mintOverrides.expiresIn = undefined;
    }
  });

  test("a token signed by another key is refused", async () => {
    const { privateKey: otherKey } = await generateKeyPair("ES256", { extractable: true });
    idp.mintOverrides.signWith = otherKey;
    try {
      const response = await attempt();
      expect(response.status).toBe(401);
      expect(((await response.json()) as { type: string }).type).toContain("invalid_id_token");
    } finally {
      idp.mintOverrides.signWith = undefined;
    }
  });

  test("an unsigned (alg: none) token is refused", async () => {
    idp.tokenBehaviour = "alg_none";
    try {
      const response = await attempt();
      expect(response.status).toBe(401);
      expect(((await response.json()) as { type: string }).type).toContain("invalid_id_token");
    } finally {
      idp.tokenBehaviour = "ok";
    }
  });

  test("a nonce from another flow is refused", async () => {
    // Validly signed and correctly addressed, but it belongs to a different sign-in.
    idp.mintOverrides.nonce = "nonce_from_somebody_elses_flow";
    try {
      const response = await attempt();
      expect(response.status).toBe(401);
      expect(((await response.json()) as { detail: string }).detail).toContain("nonce");
    } finally {
      idp.mintOverrides.nonce = undefined;
    }
  });
});

describe("the session cookie", () => {
  test("a tampered value yields no session", async () => {
    const { cookie } = await completeFlow();
    const raw = cookie.slice(cookie.indexOf("=") + 1);
    // Flip a character inside the ciphertext, not at the end: the final base64url character of a
    // sealed value can carry only padding bits, so changing it may decode to the same bytes.
    const at = Math.floor(raw.length / 2);
    const original = raw[at] ?? "A";
    const swapped = `${raw.slice(0, at)}${original === "A" ? "B" : "A"}${raw.slice(at + 1)}`;
    expect(swapped).not.toBe(raw);
    const session = await auth.getSession(
      new Request("http://app.localhost/", {
        headers: { cookie: `${cookieNames.session}=${swapped}` },
      }),
    );
    expect(session).toBeNull();
  });

  test("a value sealed under a different secret yields no session", async () => {
    const { cookie } = await completeFlow();
    const other = createMonacaAuth({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: "ffffffffffffffffffffffffffffffffffffffffffffffff",
    });
    expect(
      await other.getSession(new Request("http://app.localhost/", { headers: { cookie } })),
    ).toBeNull();
  });

  test("a flow cookie cannot be presented as a session cookie", async () => {
    const { flowValue } = await beginFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", {
        headers: { cookie: `${cookieNames.session}=${flowValue}` },
      }),
    );
    expect(session).toBeNull();
  });

  test("the sealed value is not readable JSON", async () => {
    const { cookie } = await completeFlow();
    const value = cookie.slice(cookie.indexOf("=") + 1);
    // Neither the access token nor the claims may appear in the cookie in plaintext.
    expect(value).not.toContain("at_happy");
    expect(value).not.toContain("user@demo.localhost");
  });

  test("an expired session is not returned", async () => {
    let clock = Date.now();
    const clocked = createMonacaAuth({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
      now: () => clock,
    });
    const { cookie } = await completeFlow(clocked);
    expect(
      await clocked.getSession(new Request("http://app.localhost/", { headers: { cookie } })),
    ).not.toBeNull();

    // One hour and one second later, past the default `sessionMaxAgeSeconds`.
    clock += 3601 * 1000;
    expect(
      await clocked.getSession(new Request("http://app.localhost/", { headers: { cookie } })),
    ).toBeNull();
  });
});

describe("requireSession", () => {
  test("returns a 401 problem Response rather than throwing", async () => {
    const result = await auth.requireSession(new Request("http://app.localhost/api/me"));
    expect(result).toBeInstanceOf(Response);
    const response = result as Response;
    expect(response.status).toBe(401);
    expect(response.headers.get("content-type")).toContain("application/problem+json");
    expect(((await response.json()) as { type: string }).type).toContain("unauthenticated");
  });

  test("returns the session when there is one", async () => {
    const { cookie } = await completeFlow();
    const result = await auth.requireSession(
      new Request("http://app.localhost/api/me", { headers: { cookie } }),
    );
    expect(result).not.toBeInstanceOf(Response);
    expect((result as { sub: string }).sub).toBe("acc_01h455vb4pex5vsknk084sn02q");
  });

  test("the isSession guard narrows the union", async () => {
    expect(MonacaAuth.isSession(await auth.requireSession(new Request("http://x.localhost")))).toBe(
      false,
    );
    const { cookie } = await completeFlow();
    const session = await auth.requireSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    expect(MonacaAuth.isSession(session)).toBe(true);
  });
});

describe("sign-out", () => {
  test("clears both cookies and answers 303", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-out?returnTo=/bye", {
        method: "POST",
        headers: { origin: "http://app.localhost" },
      }),
    );
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("/bye");
    expect(findCookie(response, cookieNames.session)).toContain("Max-Age=0");
    expect(findCookie(response, cookieNames.flow)).toContain("Max-Age=0");
  });

  test("a foreign returnTo is replaced with /", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-out?returnTo=https%3A%2F%2Fevil.example", {
        method: "POST",
        headers: { origin: "http://app.localhost" },
      }),
    );
    expect(response.headers.get("location")).toBe("/");
  });

  test("a GET sign-out does not clear cookies", async () => {
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-out", {
        headers: { origin: "http://app.localhost" },
      }),
    );
    expect(response.status).toBe(405);
    expect(response.headers.get("set-cookie")).toBeNull();
  });

  test.each([
    [undefined, "http://app.localhost", "missing Origin"],
    ["http://evil.example", "http://app.localhost", "foreign Origin"],
    ["http://app.localhost", "cross-site", "cross-site fetch metadata"],
  ])("refuses sign-out with %s", async (origin, fetchSite, _label) => {
    const headers = new Headers();
    if (origin !== undefined) headers.set("origin", origin);
    if (fetchSite !== "http://app.localhost") headers.set("sec-fetch-site", fetchSite);
    const response = await auth.handler(
      new Request("http://app.localhost/auth/sign-out", { method: "POST", headers }),
    );
    expect(response.status).toBe(403);
    expect(response.headers.get("set-cookie")).toBeNull();
  });
});

describe("refresh", () => {
  test("a successful refresh returns a new session with a new access token", async () => {
    const { cookie } = await completeFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    if (session === null) throw new Error("no session");
    const refreshed = await auth.refresh(session);
    expect(refreshed).not.toBeNull();
    expect(refreshed?.accessToken).toBe("at_refreshed");
    expect(refreshed?.sub).toBe(session.sub);
    // A refresh continues the same sign-in, so the nonce is unchanged.
    expect(refreshed?.claims.nonce).toBe(session.claims.nonce);
  });

  test("a refused refresh yields null, not an error the caller must catch", async () => {
    const { cookie } = await completeFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    if (session === null) throw new Error("no session");
    idp.refreshBehaviour = "400";
    try {
      expect(await auth.refresh(session)).toBeNull();
    } finally {
      idp.refreshBehaviour = "ok";
    }
  });

  test("a session without a refresh token cannot be refreshed", async () => {
    const { cookie } = await completeFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    if (session === null) throw new Error("no session");
    expect(await auth.refresh({ ...session, refreshToken: null })).toBeNull();
  });

  test("sessionCookie re-seals a refreshed session", async () => {
    const { cookie } = await completeFlow();
    const session = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie } }),
    );
    if (session === null) throw new Error("no session");
    const refreshed = await auth.refresh(session);
    if (refreshed === null) throw new Error("refresh failed");
    const next = await auth.sessionCookie(refreshed);
    expect(next).toContain("HttpOnly");
    const value = next.split(";")[0] ?? "";
    const read = await auth.getSession(
      new Request("http://app.localhost/", { headers: { cookie: value } }),
    );
    expect(read?.accessToken).toBe("at_refreshed");
  });
});

describe("discovery", () => {
  test("an issuer mismatch is refused", async () => {
    idp.discoveryIssuerOverride = "https://someone-elses-idp.example";
    try {
      const config = resolveConfig({
        baseUrl: idp.baseUrl,
        tenant: TENANT,
        clientId: CLIENT_ID,
        redirectUri: REDIRECT_URI,
        sessionSecret: SESSION_SECRET,
      });
      await expect(new OidcProvider(config).discovery()).rejects.toThrow(/does not match/);
    } finally {
      idp.discoveryIssuerOverride = null;
    }
  });

  test("discovery can be turned off entirely", async () => {
    const config = resolveConfig({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
    });
    expect(await new OidcProvider(config, { discovery: false }).discovery()).toEqual({});
  });

  test("refreshes JWKS immediately when an id token names a rotated kid", async () => {
    const config = resolveConfig({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
    });
    const provider = new OidcProvider(config);
    await provider.verifyIdToken(await idp.mint("nonce-before"), "nonce-before");
    const restore = await idp.rotateForTest();
    try {
      const claims = await provider.verifyIdToken(await idp.mint("nonce-after"), "nonce-after");
      expect(claims.nonce).toBe("nonce-after");
    } finally {
      restore();
    }
  });
});

describe("the handler", () => {
  test("answers 404 for a path it does not own", async () => {
    const response = await auth.handler(new Request("http://app.localhost/assets/app.js"));
    expect(response.status).toBe(404);
  });

  test("ownsPath agrees with the routes it serves", () => {
    expect(auth.ownsPath(new URL("http://app.localhost/auth/sign-in"))).toBe(true);
    expect(auth.ownsPath(new URL("http://app.localhost/auth/callback"))).toBe(true);
    expect(auth.ownsPath(new URL("http://app.localhost/auth/sign-out"))).toBe(true);
    expect(auth.ownsPath(new URL("http://app.localhost/other"))).toBe(false);
  });

  test("a custom basePath moves every route", async () => {
    const custom = createMonacaAuth({
      baseUrl: idp.baseUrl,
      tenant: TENANT,
      clientId: CLIENT_ID,
      redirectUri: REDIRECT_URI,
      sessionSecret: SESSION_SECRET,
      basePath: "/oidc/",
    });
    expect(custom.config.basePath).toBe("/oidc");
    const response = await custom.handler(new Request("http://app.localhost/oidc/sign-in"));
    expect(response.status).toBe(302);
    expect(await custom.handler(new Request("http://app.localhost/auth/sign-in"))).toHaveProperty(
      "status",
      404,
    );
  });
});

describe("safeReturnTo", () => {
  test.each([
    ["/dashboard", "/dashboard"],
    ["/dashboard?tab=1", "/dashboard?tab=1"],
    ["//evil.example", "/"],
    ["https://evil.example", "/"],
    ["/\\evil.example", "/"],
    ["", "/"],
    ["javascript:alert(1)", "/"],
    ["/a\\b", "/"],
    ["/\tevil.example", "/"],
    ["/path\n//evil.example", "/"],
    ["/path\u0000segment", "/"],
  ])("%s becomes %s", (input: string, expected: string) => {
    expect(safeReturnTo(input)).toBe(expected);
  });
});

describe("timingSafeEqual", () => {
  test("equal values match and different values do not", () => {
    expect(timingSafeEqual("abc", "abc")).toBe(true);
    expect(timingSafeEqual("abc", "abd")).toBe(false);
    expect(timingSafeEqual("abc", "abcd")).toBe(false);
    expect(timingSafeEqual("", "")).toBe(true);
  });
});
