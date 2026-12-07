import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { jwtVerify } from "jose";
import { CliUsageError, normaliseBaseUrl, parseCliArgs, runCli } from "./cli.ts";
import { loadCapabilities } from "./lib/capabilities.ts";
import {
  buildDpopProof,
  buildSamlIdpMetadata,
  buildSignedLogoutRequestPost,
  buildSignedLogoutRequestRedirectQuery,
  buildSignedSamlResponse,
  computeJwkThumbprint,
  deflateSamlRedirect,
  generateEs256KeyPair,
  generatePkce,
  inflateSamlRedirect,
  signClientAssertion,
  signWebhookSignature,
  stripUrlQueryAndFragment,
  totpCode,
  verifyWebhookSignature,
} from "./lib/crypto.ts";
import { FixtureManager } from "./lib/fixture.ts";
import { CookieJar, HttpClient, createAssertHelper, type HttpResponse } from "./lib/http.ts";
import { AssertionFailureError, type TestCase } from "./lib/types.ts";
import { evaluateSkipReason, filterTests } from "./runner.ts";

describe("CLI parsing & exit codes", () => {
  test("parses valid flags and normalises base-url", () => {
    const parsed = parseCliArgs([
      "--base-url=https://auth.lincube.top///",
      "--tier", "1,2",
      "--milestone", "M1,M2",
      "--feature", "F01,F03",
      "--mode", "live-safe",
      "--mock-port", "38510",
      "--tenant", "custom",
      "--org", "eng",
      "--json",
      "--dry-run",
    ]);
    expect(parsed.baseUrl).toBe("https://auth.lincube.top");
    expect(parsed.tiers).toEqual([1, 2]);
    expect(parsed.milestones).toEqual(["M1", "M2"]);
    expect(parsed.features).toEqual(["F01", "F03"]);
    expect(parsed.mode).toBe("live-safe");
    expect(parsed.mockPort).toBe(38510);
    expect(parsed.tenant).toBe("custom");
    expect(parsed.explicitTenant).toBe(true);
    expect(parsed.org).toBe("eng");
    expect(parsed.json).toBe(true);
    expect(parsed.dryRun).toBe(true);
  });

  test("rejects missing or invalid flags with CliUsageError and exit code 2", async () => {
    expect(() => parseCliArgs([])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["--base-url", "ftp://invalid"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["--base-url", "http://127.0.0.1:8081", "--tier", "9"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["--base-url", "http://127.0.0.1:8081", "--milestone", "M9"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["--base-url", "http://127.0.0.1:8081", "--feature", "F99"])).toThrow(CliUsageError);
    expect(() => parseCliArgs(["--base-url", "http://127.0.0.1:8081", "--unknown"])).toThrow(CliUsageError);
    expect(normaliseBaseUrl("http://127.0.0.1:8081/")).toBe("http://127.0.0.1:8081");

    const code2 = await runCli(["--bad-flag"], { stdout: () => {}, stderr: () => {}, skipReportWrite: true });
    expect(code2).toBe(2);
  });

  test("exit code 0 on --help and --dry-run, 0 on passing tests, 1 on failing or empty", async () => {
    const helpCode = await runCli(["--help"], { stdout: () => {}, stderr: () => {}, skipReportWrite: true });
    expect(helpCode).toBe(0);

    const dryCode = await runCli(
      ["--dry-run", "--base-url", "http://127.0.0.1:8081"],
      { stdout: () => {}, stderr: () => {}, skipReportWrite: true },
    );
    expect(dryCode).toBe(0);

    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        return new Response(JSON.stringify({ status: "ok" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });

    try {
      const baseUrl = `http://127.0.0.1:${srv.port}`;
      const passTests: TestCase[] = [
        {
          id: "T-PASS",
          name: "health check passes",
          featureId: "F01",
          reqId: "R2-HK",
          milestone: "M1",
          tier: 1,
          kind: "positive",
          async run(ctx) {
            const res = await ctx.http.get("/healthz");
            ctx.assert.equal(res.status, 200);
          },
        },
      ];
      const passCode = await runCli(
        ["--base-url", baseUrl, "--json"],
        { tests: passTests, stdout: () => {}, stderr: () => {}, skipReportWrite: true },
      );
      expect(passCode).toBe(0);

      const failTests: TestCase[] = [
        {
          id: "T-FAIL",
          name: "intentional fail",
          featureId: "F01",
          reqId: "R2-HK",
          milestone: "M1",
          tier: 2,
          kind: "negative",
          async run(ctx) {
            ctx.assert.equal(1, 2, "mismatch");
          },
        },
      ];
      const failCode = await runCli(
        ["--base-url", baseUrl],
        { tests: failTests, stdout: () => {}, stderr: () => {}, skipReportWrite: true },
      );
      expect(failCode).toBe(1);

      const emptyCode = await runCli(
        ["--base-url", baseUrl],
        { tests: [], stdout: () => {}, stderr: () => {}, skipReportWrite: true },
      );
      expect(emptyCode).toBe(1);
    } finally {
      srv.stop(true);
    }
  });
});

describe("Crypto & SAML helpers", () => {
  test("PKCE S256 matches SHA-256 base64url", () => {
    const pkce = generatePkce();
    expect(pkce.method).toBe("S256");
    const expected = createHash("sha256").update(pkce.verifier, "ascii").digest("base64url");
    expect(pkce.challenge).toBe(expected);
  });

  test("RFC 7638 thumbprint matches Rust jwk.rs vector and ignores kid/use/alg", () => {
    const rsaJwk = {
      kty: "RSA",
      n: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
      e: "AQAB",
      alg: "RS256",
      kid: "2011-04-29",
    };
    expect(computeJwkThumbprint(rsaJwk)).toBe("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");

    const ecBase = { kty: "EC", crv: "P-256", x: "a", y: "b" };
    const ecDecorated = { ...ecBase, kid: "k", use: "sig", alg: "ES256" };
    expect(computeJwkThumbprint(ecBase)).toBe(computeJwkThumbprint(ecDecorated));
  });

  test("ES256 client assertion and DPoP proofs (with and without ath)", async () => {
    const keys = await generateEs256KeyPair("kid-1");
    expect(keys.jkt.length).toBe(43);

    const tokenEndpoint = "https://auth.lincube.top/t/demo/oauth2/token";
    const assertion = await signClientAssertion({
      clientId: "agt_123",
      tokenEndpoint,
      privateKey: keys.privateKey,
      kid: keys.kid,
    });
    const verifiedAssertion = await jwtVerify(assertion, keys.publicKey, {
      issuer: "agt_123",
      audience: tokenEndpoint,
    });
    expect(verifiedAssertion.payload.sub).toBe("agt_123");
    expect(typeof verifiedAssertion.payload.jti).toBe("string");

    // Token endpoint DPoP proof (no ath, query stripped)
    expect(stripUrlQueryAndFragment("https://a.test/path?x=1#frag")).toBe("https://a.test/path");
    const tokenProof = await buildDpopProof({
      method: "POST",
      url: `${tokenEndpoint}?foo=bar`,
      privateKey: keys.privateKey,
      publicJwk: keys.publicJwk,
    });
    const verifiedTokenDpop = await jwtVerify(tokenProof, keys.publicKey, { typ: "dpop+jwt" });
    expect(verifiedTokenDpop.protectedHeader.jwk).toEqual(keys.publicJwk);
    expect("d" in (verifiedTokenDpop.protectedHeader.jwk as Record<string, unknown>)).toBe(false);
    expect(verifiedTokenDpop.payload.htm).toBe("POST");
    expect(verifiedTokenDpop.payload.htu).toBe(tokenEndpoint);
    expect(verifiedTokenDpop.payload.ath).toBeUndefined();

    // Resource endpoint DPoP proof (with ath)
    const accessToken = "eyJhbGciOiJFUzI1NiJ9.payload.sig";
    const resProof = await buildDpopProof({
      method: "GET",
      url: "https://auth.lincube.top/t/demo/oauth2/userinfo?extra=1",
      privateKey: keys.privateKey,
      publicJwk: keys.publicJwk,
      accessToken,
    });
    const verifiedResDpop = await jwtVerify(resProof, keys.publicKey, { typ: "dpop+jwt" });
    const expectedAth = createHash("sha256").update(accessToken, "utf8").digest("base64url");
    expect(verifiedResDpop.payload.ath).toBe(expectedAth);
    expect(String(verifiedResDpop.payload.ath).length).toBe(43);
  });

  test("RFC 6238 TOTP & webhook HMAC helpers", () => {
    // RFC 6238 Appendix B test vector for SHA1 secret "12345678901234567890" at t=59s -> 94287082 (8 digits)
    const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    expect(totpCode(rfcSecret, 59_000, 30, 8)).toBe("94287082");
    expect(totpCode(rfcSecret, 59_000, 30, 6)).toBe("287082");

    const sig = signWebhookSignature("whsec_abc", '{"ok":true}');
    expect(sig.startsWith("sha256=")).toBe(true);
    expect(verifyWebhookSignature("whsec_abc", '{"ok":true}', sig)).toBe(true);
    expect(verifyWebhookSignature("whsec_abc", '{"ok":false}', sig)).toBe(false);
  });

  test("SAML metadata, deflate/inflate, signed Response & LogoutRequest builders", () => {
    const xml = "<samlp:AuthnRequest ID='_1'/>";
    expect(inflateSamlRedirect(deflateSamlRedirect(xml))).toBe(xml);

    const meta = buildSamlIdpMetadata({
      entityId: "https://idp.test/meta",
      ssoUrl: "https://idp.test/sso",
      sloUrl: "https://idp.test/slo",
    });
    expect(meta).toContain("HTTP-Redirect");
    expect(meta).toContain("<ds:X509Certificate>");

    const resp = buildSignedSamlResponse({
      issuer: "https://idp.test/meta",
      inResponseTo: "_req1",
      recipient: "https://sp.test/acs",
      audience: "https://sp.test/meta",
      nameId: "alice@e2e.test",
      email: "alice@e2e.test",
    });
    expect(resp).toContain("<saml:Assertion");
    expect(resp).toContain("<ds:Signature");
    expect(resp).toContain('InResponseTo="_req1"');

    const sloPost = buildSignedLogoutRequestPost({
      issuer: "https://idp.test/meta",
      destination: "https://sp.test/slo",
      nameId: "alice@e2e.test",
    });
    expect(sloPost).toContain("<samlp:LogoutRequest");
    expect(sloPost).toContain("<ds:Signature");

    const sloRedirect = buildSignedLogoutRequestRedirectQuery({
      issuer: "https://idp.test/meta",
      destination: "https://sp.test/slo",
      nameId: "alice@e2e.test",
      relayState: "rs_1",
    });
    expect(sloRedirect).toContain("SAMLRequest=");
    expect(sloRedirect).toContain("RelayState=rs_1");
    expect(sloRedirect).toContain("SigAlg=");
    expect(sloRedirect).toContain("Signature=");
  });
});

describe("CookieJar, HttpClient & negative assertions", () => {
  test("CookieJar enforces path, hostOnly domain, Secure, and Max-Age=0 deletion", () => {
    const jar = new CookieJar();
    jar.setCookieString(
      new URL("https://auth.lincube.top/t/demo/connectors/gh/authorize"),
      "monaca_social_state=abc123; Path=/t/demo/connectors/gh; HttpOnly; SameSite=Lax; Secure",
    );
    jar.setCookieString(
      new URL("https://auth.lincube.top/t/demo/interaction/1/sign-in"),
      "monaca_session=ses_1; Path=/; HttpOnly",
    );

    // Matching path over HTTPS sends both
    const httpsHeader = jar.headerFor("https://auth.lincube.top/t/demo/connectors/gh/callback")!;
    expect(httpsHeader).toContain("monaca_social_state=abc123");
    expect(httpsHeader).toContain("monaca_session=ses_1");

    // Different path does NOT send monaca_social_state
    const otherPathHeader = jar.headerFor("https://auth.lincube.top/t/demo/oauth2/userinfo")!;
    expect(otherPathHeader).not.toContain("monaca_social_state");
    expect(otherPathHeader).toContain("monaca_session=ses_1");

    // HTTP does NOT send Secure cookie
    const httpHeader = jar.headerFor("http://auth.lincube.top/t/demo/connectors/gh/callback");
    expect(httpHeader).toBe("monaca_session=ses_1");

    // Different host does NOT send hostOnly cookie
    expect(jar.headerFor("https://sub.auth.lincube.top/t/demo/")).toBeUndefined();

    // Max-Age=0 removes cookie
    jar.setCookieString(new URL("https://auth.lincube.top/"), "monaca_session=; Path=/; Max-Age=0");
    expect(jar.getCookie("monaca_session")).toBeUndefined();
  });

  test("HttpClient does not follow redirects automatically", async () => {
    const srv = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        return new Response(null, {
          status: 302,
          headers: {
            location: "/next?code=123",
            "set-cookie": "monaca_session=s1; Path=/; HttpOnly",
          },
        });
      },
    });
    try {
      const client = new HttpClient(`http://127.0.0.1:${srv.port}`);
      const res = await client.get("/start");
      expect(res.status).toBe(302);
      expect(res.location).toBe("/next?code=123");
      expect(client.jar.getCookie("monaca_session")?.value).toBe("s1");
    } finally {
      srv.stop(true);
    }
  });

  test("assert.problem / assert.tokenError / assert.bearerChallenge reject invalid responses", () => {
    const assert = createAssertHelper();

    const validProblem: HttpResponse = {
      status: 409,
      headers: new Headers({ "content-type": "application/problem+json" }),
      text: "",
      json: {
        type: "https://monaca.dev/errors/account-exists",
        title: "Account already exists",
        status: 409,
        monaca_error_code: "MONACA_ACCOUNT_EXISTS",
      },
      location: null,
      url: "http://127.0.0.1/test",
    };
    expect(assert.problem(validProblem, 409, "MONACA_ACCOUNT_EXISTS").monaca_error_code).toBe(
      "MONACA_ACCOUNT_EXISTS",
    );
    expect(() => assert.problem(validProblem, 400, "MONACA_ACCOUNT_EXISTS")).toThrow(AssertionFailureError);
    expect(() => assert.problem(validProblem, 409, "MONACA_OTHER")).toThrow(AssertionFailureError);

    const validTokenErr: HttpResponse = {
      status: 401,
      headers: new Headers({ "www-authenticate": 'Basic realm="monaca"' }),
      text: "",
      json: { error: "invalid_client", error_description: "bad secret" },
      location: null,
      url: "http://127.0.0.1/oauth2/token",
    };
    expect(assert.tokenError(validTokenErr, 401, "invalid_client").error).toBe("invalid_client");
    expect(() =>
      assert.tokenError({ ...validTokenErr, headers: new Headers() }, 401, "invalid_client"),
    ).toThrow(AssertionFailureError);

    const bearerRes: HttpResponse = {
      status: 403,
      headers: new Headers({ "www-authenticate": 'Bearer error="insufficient_scope", scope="tools:write"' }),
      text: "",
      json: null,
      location: null,
      url: "http://127.0.0.1/mcp/demo",
    };
    assert.bearerChallenge(bearerRes, 403, "insufficient_scope", "tools:write");
    expect(() => assert.bearerChallenge(bearerRes, 401, "invalid_token")).toThrow(AssertionFailureError);
  });
});

describe("Capabilities & FixtureManager", () => {
  test("loadCapabilities dynamically probes @monaca/sdk and @monaca/core safely", async () => {
    const caps = await loadCapabilities();
    expect(caps.sdk.available).toBe(true);
    expect(typeof caps.sdk.createMonacaClient).toBe("function");
    // @monaca/core loads when native binary exists or gracefully reports error otherwise
    expect(typeof caps.core.available).toBe("boolean");
  });

  test("FixtureManager enforces bootstrap admin guards and LIFO snapshot/restore", async () => {
    const fm = new FixtureManager({
      baseUrl: "http://127.0.0.1:8081",
      tenant: "demo",
      org: "acme",
      adminSecret: "a",
      consoleSecret: "c",
      internalSecret: "i",
      runId: "run1",
    });

    expect(() => fm.assertNotProtected("admin@demo.localhost")).toThrow();
    expect(() => fm.assertNotProtected("MONACA-ADMIN")).toThrow();
    expect(() => fm.assertNotProtected("monaca-console")).toThrow();
    expect(() => fm.assertNotProtected(fm.email("user1"))).not.toThrow();
    expect(fm.prefix("client")).toBe("suite-run1-client");

    let value = "original";
    await expect(
      fm.withSnapshot(
        {
          label: "setting",
          get: async () => value,
          restore: async (prev) => {
            value = prev;
          },
        },
        async () => {
          value = "mutated";
          throw new Error("boom");
        },
      ),
    ).rejects.toThrow("boom");
    expect(value).toBe("original");

    const order: string[] = [];
    fm.registerCleanup("first", async () => {
      order.push("first");
    });
    fm.registerCleanup("failing", async () => {
      order.push("failing");
      throw new Error("cleanup err");
    });
    fm.registerCleanup("last", async () => {
      order.push("last");
    });
    const errs = await fm.cleanupAll();
    expect(order).toEqual(["last", "failing", "first"]);
    expect(errs.length).toBe(1);
  });

  test("runner filterTests and evaluateSkipReason respect capability gates strictly", () => {
    const t1: TestCase = {
      id: "F01-1",
      name: "core",
      featureId: "F01",
      reqId: "R1",
      milestone: "M1",
      tier: 1,
      kind: "positive",
      async run() {},
    };
    const t2: TestCase = {
      id: "F34-1",
      name: "dev override",
      featureId: "F34",
      reqId: "R2-03",
      milestone: "M4",
      tier: 1,
      kind: "positive",
      requires: { devOverrides: true, mocks: ["china-social"] },
      async run() {},
    };
    const t3: TestCase = {
      id: "F09-1",
      name: "gateway",
      featureId: "F09",
      reqId: "R9",
      milestone: "M1",
      tier: 1,
      kind: "positive",
      requires: { gateway: true },
      async run() {},
    };

    expect(filterTests([t1, t2, t3], { milestones: ["M1"] }).map((t) => t.id)).toEqual(["F01-1", "F09-1"]);
    expect(
      evaluateSkipReason(t1, {
        mode: "live-safe",
        canProvisionCli: false,
        surface: { hasGatewayBff: false, hasMcpDemo: false, hasReadyz: false, hasInternalMail: false },
        hasMtlsCert: false,
      }),
    ).toBeNull();
    expect(
      evaluateSkipReason(t2, {
        mode: "live-safe",
        canProvisionCli: false,
        surface: { hasGatewayBff: true, hasMcpDemo: true, hasReadyz: true, hasInternalMail: false },
        hasMtlsCert: false,
      }),
    ).toContain("live-safe");
    expect(
      evaluateSkipReason(t3, {
        mode: "local-mocks",
        canProvisionCli: false,
        surface: { hasGatewayBff: false, hasMcpDemo: false, hasReadyz: true, hasInternalMail: true },
        hasMtlsCert: false,
      }),
    ).toContain("/bff/*");
  });
});
