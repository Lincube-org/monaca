import { describe, expect, test } from "bun:test";
import {
  createLocalJWKSet,
  decodeProtectedHeader,
  exportJWK,
  generateKeyPair,
  jwtVerify,
  type JWK,
} from "jose";
import {
  MonacaAgentTokenError,
  exchangeAgentToken,
  signClientAssertion,
} from "./index.ts";

describe("@monaca/sdk agent helpers", () => {
  test("signClientAssertion produces an ES256 JWT verifiable against the public JWK", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwk = await exportJWK(publicKey);
    const kid = "agent-key-1";
    const tokenEndpoint = "https://auth.example.test/t/demo/oauth2/token";
    const agentId = "agt_01j00000000000000000000001";

    const jwt = await signClientAssertion({
      agentId,
      tokenEndpoint,
      privateKey,
      kid,
    });

    const header = decodeProtectedHeader(jwt);
    expect(header.alg).toBe("ES256");
    expect(header.typ).toBe("JWT");
    expect(header.kid).toBe(kid);

    const jwkSet = createLocalJWKSet({ keys: [{ ...jwk, kid, alg: "ES256", use: "sig" } as JWK] });
    const { payload } = await jwtVerify(jwt, jwkSet, {
      issuer: agentId,
      subject: agentId,
      audience: tokenEndpoint,
    });

    expect(typeof payload.jti).toBe("string");
    expect((payload.jti as string).length).toBeGreaterThan(0);
    expect(typeof payload.iat).toBe("number");
    expect(typeof payload.exp).toBe("number");
    expect((payload.exp as number) - (payload.iat as number)).toBe(60);
  });

  test("signClientAssertion honors explicit clientId, jti, iat, expSeconds, and optional kid", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwk = await exportJWK(publicKey);
    const tokenEndpoint = "https://auth.example.test/t/demo/oauth2/token";
    const iat = Math.floor(Date.now() / 1000) - 600;

    const jwt = await signClientAssertion({
      clientId: "cli_custom",
      agentId: "agt_ignored",
      tokenEndpoint,
      privateKey,
      jti: "fixed-jti-123",
      iat,
      expSeconds: 45,
    });

    const header = decodeProtectedHeader(jwt);
    expect(header.kid).toBeUndefined();
    const { payload } = await jwtVerify(jwt, jwk, {
      currentDate: new Date((iat + 10) * 1000),
    });
    expect(payload.iss).toBe("cli_custom");
    expect(payload.sub).toBe("cli_custom");
    expect(payload.jti).toBe("fixed-jti-123");
    expect(payload.iat).toBe(iat);
    expect(payload.exp).toBe(iat + 45);
  });

  test("signClientAssertion rejects missing subject or tokenEndpoint", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    await expect(
      signClientAssertion({
        tokenEndpoint: "https://auth.example.test/t/demo/oauth2/token",
        privateKey,
      }),
    ).rejects.toThrow("clientId or agentId");

    await expect(
      signClientAssertion({
        agentId: "agt_1",
        tokenEndpoint: "   ",
        privateKey,
      }),
    ).rejects.toThrow("tokenEndpoint");
  });

  test("exchangeAgentToken posts RFC 7523/9396/8707 form body and verifies assertion signature", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const pubJwk = await exportJWK(publicKey);
    const kid = "k-1";
    const agentId = "agt_01j00000000000000000000002";
    const grantId = "grt_01j00000000000000000000003";
    const resource = "https://mcp.example.test/tools";

    let capturedUrl = "";
    let capturedBody = "";
    let capturedContentType = "";

    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      capturedUrl = typeof input === "string" ? input : input.toString();
      capturedBody = String(init?.body ?? "");
      const headers = new Headers(init?.headers);
      capturedContentType = headers.get("content-type") ?? "";
      return new Response(
        JSON.stringify({
          access_token: "at.jwt.value",
          token_type: "Bearer",
          expires_in: 300,
          scope: ["tools:read"],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    };

    const result = await exchangeAgentToken({
      baseUrl: "https://auth.example.test/",
      tenant: "demo",
      agentId,
      grantId,
      privateKey,
      kid,
      scopes: ["tools:read", "tools:list"],
      resource,
      fetch: mockFetch,
    });

    expect(result.access_token).toBe("at.jwt.value");
    expect(result.token_type).toBe("Bearer");
    expect(result.expires_in).toBe(300);
    expect(capturedUrl).toBe("https://auth.example.test/t/demo/oauth2/token");
    expect(capturedContentType).toBe("application/x-www-form-urlencoded");

    const params = new URLSearchParams(capturedBody);
    expect(params.get("grant_type")).toBe("client_credentials");
    expect(params.get("client_assertion_type")).toBe(
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    );
    expect(params.get("authorization_details")).toBe(
      JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
    );
    expect(params.get("scope")).toBe("tools:read tools:list");
    expect(params.get("resource")).toBe(resource);

    const assertion = params.get("client_assertion") ?? "";
    const jwkSet = createLocalJWKSet({
      keys: [{ ...pubJwk, kid, alg: "ES256", use: "sig" } as JWK],
    });
    const { payload } = await jwtVerify(assertion, jwkSet, {
      issuer: agentId,
      subject: agentId,
      audience: capturedUrl,
    });
    expect(typeof payload.jti).toBe("string");
  });

  test("exchangeAgentToken throws informative errors containing monaca_error_code or OAuth error", async () => {
    const { privateKey } = await generateKeyPair("ES256");

    const problemFetch: typeof globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          type: "https://monaca.dev/errors/grant_revoked",
          title: "Grant revoked",
          status: 409,
          detail: "grant grt_1 was revoked",
          monaca_error_code: "MONACA_GRANT_REVOKED",
        }),
        { status: 409, headers: { "content-type": "application/problem+json" } },
      );

    let caughtProblem: unknown;
    try {
      await exchangeAgentToken({
        tokenEndpoint: "https://auth.example.test/t/demo/oauth2/token",
        agentId: "agt_1",
        grantId: "grt_1",
        privateKey,
        scope: "tools:read",
        fetch: problemFetch,
      });
    } catch (err) {
      caughtProblem = err;
    }
    expect(caughtProblem).toBeInstanceOf(MonacaAgentTokenError);
    expect((caughtProblem as Error).message).toContain("MONACA_GRANT_REVOKED");

    const oauthFetch: typeof globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: "invalid_scope",
          error_description: "requested scope exceeds grant",
        }),
        { status: 400, headers: { "content-type": "application/json" } },
      );

    let caughtOauth: unknown;
    try {
      await exchangeAgentToken({
        tokenEndpoint: "https://auth.example.test/t/demo/oauth2/token",
        agentId: "agt_1",
        grantId: "grt_1",
        privateKey,
        fetch: oauthFetch,
      });
    } catch (err) {
      caughtOauth = err;
    }
    expect(caughtOauth).toBeInstanceOf(MonacaAgentTokenError);
    expect((caughtOauth as Error).message).toContain("invalid_scope");
  });
});
