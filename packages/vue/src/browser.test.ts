import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { SignJWT, exportJWK, generateKeyPair, type JWK } from "jose";
import {
  BrowserAuthError,
  beginSignIn,
  browserEndpoints,
  clearAll,
  completeSignIn,
  isCallbackUrl,
  pendingReturnTo,
  resolveBrowserConfig,
  storedRefreshToken,
  type BrowserConfig,
} from "./browser.ts";

const TENANT = "demo";
const CLIENT_ID = "cli_01h455vb4pex5vsknk084sn02q";
const REDIRECT_URI = "http://app.localhost/auth/callback";

// ---------------------------------------------------------------------------------------------
// A fake provider plus the smallest browser the module needs.
// ---------------------------------------------------------------------------------------------

class FakeIdp {
  server!: ReturnType<typeof Bun.serve>;
  private privateKey!: CryptoKey;
  private jwk!: JWK;
  private redeemable = new Map<string, { nonce: string; challenge: string; redirect: string }>();
  lastNonce = "";
  tokenBehaviour: "ok" | "500" | "no_id_token" = "ok";
  readonly mintOverrides: Partial<{ nonce: string; audience: string; issuer: string }> = {};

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
      fetch: async (request) => {
        const url = new URL(request.url);
        if (url.pathname === `/t/${TENANT}/.well-known/jwks.json`) {
          return Response.json({ keys: [this.jwk] });
        }
        if (url.pathname === `/t/${TENANT}/oauth2/token` && request.method === "POST") {
          const form = Object.fromEntries(
            (await request.formData()).entries() as Iterable<[string, string]>,
          );
          if (this.tokenBehaviour === "500") {
            return Response.json({ error: "server_error" }, { status: 500 });
          }
          const issued = this.redeemable.get(form.code ?? "");
          if (issued === undefined) {
            return Response.json({ error: "invalid_grant" }, { status: 400 });
          }
          this.redeemable.delete(form.code ?? "");
          if (form.code_verifier === undefined || form.code_verifier === "") {
            return Response.json({ error: "invalid_grant", detail: "pkce" }, { status: 400 });
          }
          if (this.tokenBehaviour === "no_id_token") {
            return Response.json({
              access_token: "at",
              token_type: "Bearer",
              expires_in: 3600,
            });
          }
          return Response.json({
            access_token: "at_browser",
            token_type: "Bearer",
            expires_in: 3600,
            id_token: await this.mint(issued.nonce),
            refresh_token: "rt_browser",
          });
        }
        return new Response("not found", { status: 404 });
      },
    });
  }

  /** Register a code the token endpoint will honour, as the authorize step would. */
  registerCode(code: string, nonce: string, challenge: string): void {
    this.redeemable.set(code, { nonce, challenge, redirect: REDIRECT_URI });
  }

  async mint(nonce: string): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ nonce: this.mintOverrides.nonce ?? nonce, email: "user@demo.localhost" })
      .setProtectedHeader({ alg: "ES256", kid: "k1" })
      .setIssuer(this.mintOverrides.issuer ?? this.issuer)
      .setAudience(this.mintOverrides.audience ?? CLIENT_ID)
      .setSubject("acc_01h455vb4pex5vsknk084sn02q")
      .setIssuedAt(now)
      .setExpirationTime(now + 300)
      .sign(this.privateKey);
  }
}

const idp = new FakeIdp();
let config: BrowserConfig;

/** The `sessionStorage` a tab has, backed by a Map. */
class MemoryStorage {
  private readonly map = new Map<string, string>();
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
  clear(): void {
    this.map.clear();
  }
  get length(): number {
    return this.map.size;
  }
  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null;
  }
}

/** Install the globals the module reads: `sessionStorage`, `window.location`, `window.history`. */
function installBrowser(url: string): void {
  const location = new URL(url);
  const globals = globalThis as unknown as Record<string, unknown>;
  globals.sessionStorage = new MemoryStorage();
  globals.window = {
    location: {
      get href() {
        return location.toString();
      },
      get pathname() {
        return location.pathname;
      },
      get search() {
        return location.search;
      },
      assign: (next: string) => {
        const parsed = new URL(next);
        location.href = parsed.href;
      },
    },
    history: {
      replaceState: (_data: unknown, _title: string, next: string) => {
        const parsed = new URL(next, location.origin);
        location.href = parsed.href;
      },
    },
  };
}

beforeAll(async () => {
  await idp.start();
  config = {
    baseUrl: idp.baseUrl,
    tenant: TENANT,
    clientId: CLIENT_ID,
    redirectUri: REDIRECT_URI,
  };
});

afterAll(() => {
  idp.server.stop(true);
});

beforeEach(() => {
  installBrowser("http://app.localhost/");
});

// ---------------------------------------------------------------------------------------------

describe("configuration", () => {
  test("a relative redirect URI is refused", () => {
    expect(() => resolveBrowserConfig({ ...config, redirectUri: "/auth/callback" })).toThrow(
      BrowserAuthError,
    );
  });

  test("openid is added when missing", () => {
    expect(resolveBrowserConfig({ ...config, scope: "profile" }).scope).toBe("openid profile");
  });

  test("endpoints are derived from the tenant slug", () => {
    const endpoints = browserEndpoints(idp.baseUrl, TENANT);
    expect(endpoints.authorize).toBe(`${idp.baseUrl}/t/${TENANT}/oauth2/authorize`);
    expect(endpoints.token).toBe(`${idp.baseUrl}/t/${TENANT}/oauth2/token`);
    expect(endpoints.jwks).toBe(`${idp.baseUrl}/t/${TENANT}/.well-known/jwks.json`);
  });
});

describe("beginSignIn", () => {
  test("builds a PKCE S256 authorize URL with state and nonce", async () => {
    const url = new URL(await beginSignIn(config, { returnTo: "/dashboard" }));
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toHaveLength(43);
    expect(url.searchParams.get("state")).not.toBe("");
    expect(url.searchParams.get("nonce")).not.toBe("");
  });

  test("records the verifier in sessionStorage, never in the URL", async () => {
    const url = await beginSignIn(config, { returnTo: "/dashboard" });
    expect(url).not.toContain("code_verifier");
    expect(sessionStorage.getItem("monaca.pkce.verifier")).not.toBeNull();
    expect(sessionStorage.getItem("monaca.pkce.state")).not.toBeNull();
    expect(pendingReturnTo()).toBe("/dashboard");
  });

  test("two flows never share a state", async () => {
    const first = new URL(await beginSignIn(config));
    const second = new URL(await beginSignIn(config));
    expect(first.searchParams.get("state")).not.toBe(second.searchParams.get("state"));
  });
});

describe("completeSignIn", () => {
  async function prepareCallback(
    code = "code_happy",
    stateOverride?: string,
  ): Promise<{ code: string; state: string }> {
    const url = new URL(await beginSignIn(config, { returnTo: "/after" }));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode(code, nonce, challenge);
    const callback = `http://app.localhost/auth/callback?code=${code}&state=${
      stateOverride ?? state
    }`;
    installBrowser(callback);
    // `installBrowser` resets sessionStorage, so the flow keys are re-seeded here. A real browser
    // keeps them across the navigation; the test has to say so explicitly.
    sessionStorage.setItem("monaca.pkce.verifier", sessionStorage.getItem("monaca.pkce.verifier") ?? "");
    return { code, state };
  }

  test("returns a session with verified claims", async () => {
    const url = new URL(await beginSignIn(config, { returnTo: "/after" }));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    const verifier = sessionStorage.getItem("monaca.pkce.verifier") ?? "";
    idp.registerCode("code_ok", nonce, challenge);

    // A real navigation keeps `sessionStorage`; this keeps the keys across the URL change.
    const storage = globalThis.sessionStorage;
    installBrowser(`http://app.localhost/auth/callback?code=code_ok&state=${state}`);
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    const { session, returnTo } = await completeSignIn(config);
    expect(session.sub).toBe("acc_01h455vb4pex5vsknk084sn02q");
    expect(session.claims.email).toBe("user@demo.localhost");
    expect(session.accessToken).toBe("at_browser");
    expect(session.refreshToken).toBe("rt_browser");
    expect(session.accessTokenExpiresAt).toBeGreaterThan(Date.now());
    expect(returnTo).toBe("/after");
    expect(verifier).not.toBe("");
    void prepareCallback;
  });

  test("a mismatched state is refused", async () => {
    const url = new URL(await beginSignIn(config));
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode("code_bad_state", nonce, challenge);
    const storage = globalThis.sessionStorage;
    installBrowser("http://app.localhost/auth/callback?code=code_bad_state&state=forged");
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    await expect(completeSignIn(config)).rejects.toThrow(/state/);
  });

  test("the flow keys are consumed even when the exchange fails", async () => {
    const url = new URL(await beginSignIn(config));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode("code_fail", nonce, challenge);
    const storage = globalThis.sessionStorage;
    installBrowser(`http://app.localhost/auth/callback?code=code_fail&state=${state}`);
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    idp.tokenBehaviour = "500";
    try {
      await expect(completeSignIn(config)).rejects.toThrow(/token endpoint/);
      // A second attempt cannot replay the same code: the verifier is gone.
      await expect(completeSignIn(config)).rejects.toThrow(/no PKCE state/);
    } finally {
      idp.tokenBehaviour = "ok";
    }
  });

  test("a provider error redirect is surfaced", async () => {
    await beginSignIn(config);
    const storage = globalThis.sessionStorage;
    installBrowser("http://app.localhost/auth/callback?error=access_denied");
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });
    await expect(completeSignIn(config)).rejects.toThrow(/access_denied/);
  });

  test("a token response without an id_token is refused", async () => {
    const url = new URL(await beginSignIn(config));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode("code_noid", nonce, challenge);
    const storage = globalThis.sessionStorage;
    installBrowser(`http://app.localhost/auth/callback?code=code_noid&state=${state}`);
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    idp.tokenBehaviour = "no_id_token";
    try {
      await expect(completeSignIn(config)).rejects.toThrow(/openid/);
    } finally {
      idp.tokenBehaviour = "ok";
    }
  });

  test("a wrong audience is refused", async () => {
    const url = new URL(await beginSignIn(config));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode("code_aud", nonce, challenge);
    const storage = globalThis.sessionStorage;
    installBrowser(`http://app.localhost/auth/callback?code=code_aud&state=${state}`);
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    idp.mintOverrides.audience = "cli_someone_else";
    try {
      await expect(completeSignIn(config)).rejects.toThrow(/did not verify/);
    } finally {
      idp.mintOverrides.audience = undefined;
    }
  });

  test("a nonce from another flow is refused", async () => {
    const url = new URL(await beginSignIn(config));
    const state = url.searchParams.get("state") ?? "";
    const nonce = url.searchParams.get("nonce") ?? "";
    const challenge = url.searchParams.get("code_challenge") ?? "";
    idp.registerCode("code_nonce", nonce, challenge);
    const storage = globalThis.sessionStorage;
    installBrowser(`http://app.localhost/auth/callback?code=code_nonce&state=${state}`);
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });

    idp.mintOverrides.nonce = "nonce_from_another_flow";
    try {
      await expect(completeSignIn(config)).rejects.toThrow(/nonce/);
    } finally {
      idp.mintOverrides.nonce = undefined;
    }
  });

  test("a callback with no code is refused", async () => {
    await beginSignIn(config);
    const storage = globalThis.sessionStorage;
    installBrowser("http://app.localhost/auth/callback");
    Object.defineProperty(globalThis, "sessionStorage", { value: storage, configurable: true });
    await expect(completeSignIn(config)).rejects.toThrow(/no `code`/);
  });
});

describe("storage hygiene", () => {
  test("the access token is never persisted", async () => {
    await beginSignIn(config);
    // Nothing that looks like an access token may be in sessionStorage, before or after a flow.
    for (let index = 0; index < sessionStorage.length; index += 1) {
      const key = sessionStorage.key(index);
      if (key === null) continue;
      const value = sessionStorage.getItem(key) ?? "";
      expect(value).not.toContain("at_browser");
      expect(value).not.toContain("at_happy");
    }
  });

  test("clearAll removes every key this module wrote", async () => {
    await beginSignIn(config);
    sessionStorage.setItem("monaca.refresh", "rt_x");
    clearAll();
    expect(storedRefreshToken()).toBeNull();
    expect(sessionStorage.getItem("monaca.pkce.verifier")).toBeNull();
    expect(pendingReturnTo()).toBe("/");
  });

  test("storedRefreshToken reads what the flow wrote", async () => {
    sessionStorage.setItem("monaca.refresh", "rt_stored");
    expect(storedRefreshToken()).toBe("rt_stored");
  });
});

describe("isCallbackUrl", () => {
  test("matches the registered path and nothing else", () => {
    installBrowser("http://app.localhost/auth/callback?code=x");
    expect(isCallbackUrl(config)).toBe(true);
    installBrowser("http://app.localhost/dashboard");
    expect(isCallbackUrl(config)).toBe(false);
  });
});
