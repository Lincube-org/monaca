import {
  buildDpopProof,
  buildSamlIdpMetadata,
  buildSignedLogoutRequestPost,
  buildSignedLogoutRequestRedirectQuery,
  buildSignedSamlResponse,
  deflateSamlRedirect,
  encodeSamlPost,
  generateEs256KeyPair,
  generatePkce,
  inflateSamlRedirect,
  signClientAssertion,
  totpCode,
  type Es256KeyMaterial,
} from "../../lib/crypto.ts";
import type { HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

interface CreatedClient {
  id: string;
  clientId: string;
  secret?: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
}

interface CreatedAccount {
  id: string;
  email: string;
  password: string;
}

function asObj(val: unknown, label = "JSON object"): Record<string, unknown> {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  }
  return val as Record<string, unknown>;
}

function asStr(val: unknown, label = "string"): string {
  if (typeof val !== "string" || val.length === 0) {
    throw new Error(`Expected non-empty ${label}, got ${JSON.stringify(val)}`);
  }
  return val;
}

function encodeBasic(clientId: string, secret: string): string {
  return `Basic ${btoa(`${clientId}:${secret}`)}`;
}

function makeClientId(ctx: TestContext, label: string): string {
  const cleanLabel = label.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "") || "cli";
  const runTail = ctx.fixtures.runId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(-6) || "000000";
  const uniq = crypto.randomUUID().slice(0, 6);
  const suffix = `${runTail}-${uniq}`;
  const maxHead = Math.max(1, 32 - 6 - 1 - suffix.length);
  const head = cleanLabel.slice(0, maxHead).replace(/-+$/g, "") || "c";
  return `suite-${head}-${suffix}`.slice(0, 32).replace(/-+$/g, "");
}

async function createTempClient(
  ctx: TestContext,
  adminToken: string,
  opts: {
    label: string;
    kind?: "public" | "confidential";
    scopes?: string[];
    isThirdParty?: boolean;
  },
): Promise<CreatedClient> {
  const clientId = makeClientId(ctx, opts.label);
  ctx.fixtures.assertNotProtected(clientId);
  const redirectUri = `http://127.0.0.1:59999/cb/${clientId}`;
  const postLogoutRedirectUri = `http://127.0.0.1:59999/logout/${clientId}`;
  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E Neg ${opts.label}`,
      kind: opts.kind ?? "confidential",
      redirect_uris: [redirectUri],
      post_logout_redirect_uris: [postLogoutRedirectUri],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
      is_third_party: opts.isThirdParty ?? false,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/clients failed: ${res.text}`);
  const body = asObj(res.json);
  const id = asStr(body.id);
  const secret = typeof body.client_secret === "string" ? body.client_secret : undefined;
  ctx.fixtures.registerCleanup(`delete client ${clientId}`, async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/clients/${encodeURIComponent(id)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  });
  return { id, clientId, secret, redirectUri, postLogoutRedirectUri };
}

async function deleteTempClient(ctx: TestContext, adminToken: string, id: string): Promise<void> {
  await ctx.http.delete(`/v1/clients/${encodeURIComponent(id)}`, {
    useJar: false,
    headers: { authorization: `Bearer ${adminToken}` },
  });
}

async function createTempAccount(
  ctx: TestContext,
  adminToken: string,
  opts: { label: string; email?: string; password?: string },
): Promise<CreatedAccount> {
  const email = opts.email ?? ctx.fixtures.email(opts.label);
  ctx.fixtures.assertNotProtected(email);
  const password = opts.password ?? `Pw!${crypto.randomUUID().slice(0, 12)}Aa9`;
  const res = await ctx.http.postJson(
    "/v1/accounts",
    { email, display_name: `Neg ${opts.label}`, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/accounts failed: ${res.text}`);
  const id = asStr(asObj(res.json).id);
  ctx.fixtures.registerCleanup(`delete account ${email}`, async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/accounts/${encodeURIComponent(id)}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  });
  return { id, email, password };
}

async function deleteTempAccount(ctx: TestContext, adminToken: string, account: { id: string; email: string }): Promise<void> {
  await ctx.http.delete(
    `/v1/accounts/${encodeURIComponent(account.id)}?confirm=${encodeURIComponent(account.email)}`,
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
}

function extractInteractionId(res: HttpResponse, baseUrl: string): string {
  const iid = new URL(res.location!, baseUrl).searchParams.get("interaction");
  if (!iid) {
    throw new Error(`Missing interaction param on ${res.location}`);
  }
  return iid;
}

function extractCode(redirectTo: string): string {
  const code = new URL(redirectTo).searchParams.get("code");
  if (!code) {
    throw new Error(`Missing code param on ${redirectTo}`);
  }
  return code;
}

async function startAuth(
  ctx: TestContext,
  opts: {
    clientId: string;
    redirectUri: string;
    scope?: string;
    organization?: string;
    dpopJkt?: string;
  },
): Promise<{ interactionId: string; verifier: string }> {
  const pkce = generatePkce();
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state: `neg-${crypto.randomUUID().slice(0, 8)}`,
    nonce: `negn-${crypto.randomUUID().slice(0, 8)}`,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
    ...(opts.organization ? { organization: opts.organization } : {}),
    ...(opts.dpopJkt ? { dpop_jkt: opts.dpopJkt } : {}),
  });
  const res = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${params}`);
  ctx.assert.equal(res.status, 302, `Expected 302 from authorize, got ${res.status}: ${res.text}`);
  return { interactionId: extractInteractionId(res, ctx.baseUrl), verifier: pkce.verifier };
}

async function signInCodeAndExchange(
  ctx: TestContext,
  opts: {
    client: CreatedClient;
    email: string;
    password: string;
    scope?: string;
    dpopKey?: Es256KeyMaterial;
  },
): Promise<{ accessToken: string; idToken: string; refreshToken?: string }> {
  const { interactionId, verifier } = await startAuth(ctx, {
    clientId: opts.client.clientId,
    redirectUri: opts.client.redirectUri,
    scope: opts.scope,
    organization: ctx.org,
  });
  const s = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(s.status, 200, `sign-in failed: ${s.text}`);
  const code = extractCode(asStr(asObj(s.json).redirect_to));
  const headers: Record<string, string> = {};
  if (opts.client.secret) {
    headers.authorization = encodeBasic(opts.client.clientId, opts.client.secret);
  }
  if (opts.dpopKey) {
    headers.dpop = await buildDpopProof({
      method: "POST",
      url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
      privateKey: opts.dpopKey.privateKey,
      publicJwk: opts.dpopKey.publicJwk,
    });
  }
  const t = await ctx.http.postForm(
    `/t/${ctx.tenant}/oauth2/token`,
    {
      grant_type: "authorization_code",
      code,
      redirect_uri: opts.client.redirectUri,
      code_verifier: verifier,
      ...(opts.client.secret ? {} : { client_id: opts.client.clientId }),
    },
    { useJar: false, headers },
  );
  ctx.assert.equal(t.status, 200, `token failed: ${t.text}`);
  const body = asObj(t.json);
  return {
    accessToken: asStr(body.access_token),
    idToken: asStr(body.id_token),
    refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
  };
}

async function createAgentSetup(
  ctx: TestContext,
  adminToken: string,
  opts: { label: string; scopes: string[]; resource: string },
): Promise<{
  account: CreatedAccount;
  agentId: string;
  keyId: string;
  kid: string;
  keyPair: Es256KeyMaterial;
  grantId: string;
  cleanup: () => Promise<void>;
}> {
  const account = await createTempAccount(ctx, adminToken, { label: `${opts.label}-own` });
  await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: account.id, role: "member" },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  const agRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents`,
    { name: ctx.fixtures.prefix(`${opts.label}-ag`), owner_account_id: account.id },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agRes.status, 201);
  const agentId = asStr(asObj(agRes.json).id);
  const keyPair = await generateEs256KeyPair(`kid-${opts.label}`);
  const kRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(agentId)}/keys`,
    { public_jwk: keyPair.publicJwk, alg: "ES256", kid: keyPair.kid },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(kRes.status, 201);
  const keyId = asStr(asObj(kRes.json).id);
  const gRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/grants`,
    { agent_id: agentId, account_id: account.id, scopes: opts.scopes, resource: opts.resource },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(gRes.status, 201);
  const grantId = asStr(asObj(gRes.json).id);

  const cleanup = async (): Promise<void> => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    const h = { authorization: `Bearer ${tok}` };
    await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, { useJar: false, headers: h });
    await ctx.http.delete(
      `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(keyId)}`,
      { useJar: false, headers: h },
    );
    await ctx.http.delete(`/v1/orgs/${ctx.org}/members/${encodeURIComponent(account.id)}`, { useJar: false, headers: h });
    await deleteTempAccount(ctx, tok, account);
  };
  ctx.fixtures.registerCleanup(`agent neg ${opts.label}`, cleanup);
  return { account, agentId, keyId, kid: keyPair.kid, keyPair, grantId, cleanup };
}

function tamperJwtSignature(jwt: string): string {
  const parts = jwt.split(".");
  if (parts.length !== 3 || !parts[2]) {
    throw new Error("Expected 3-segment JWT");
  }
  const sig = parts[2];
  const flipped = (sig[0] === "A" ? "B" : "A") + sig.slice(1);
  return `${parts[0]}.${parts[1]}.${flipped}`;
}

export const tests: TestCase[] = [
  // =========================================================================
  // F01: Health, Version, Discovery & JWKS (Negative / Boundary)
  // =========================================================================
  {
    id: "T2-F01-01",
    name: "Unknown tenant on OIDC discovery, RFC 8414, and JWKS returns 404 MONACA_NOT_FOUND",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const missing = ctx.fixtures.prefix("no-tenant");
      const r1 = await ctx.http.get(`/t/${missing}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.problem(r1, 404, "MONACA_NOT_FOUND");
      const r2 = await ctx.http.get(`/.well-known/oauth-authorization-server/t/${missing}`, { useJar: false });
      ctx.assert.problem(r2, 404, "MONACA_NOT_FOUND");
      const r3 = await ctx.http.get(`/t/${missing}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.problem(r3, 404, "MONACA_NOT_FOUND");
    },
  },
  {
    id: "T2-F01-02",
    name: "Tampered JWT signature is rejected on /v1, /userinfo, and /end-session",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f01-tamper" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f01-tamper" });
      try {
        const { accessToken, idToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
        });
        const badAccess = tamperJwtSignature(accessToken);
        const badId = tamperJwtSignature(idToken);

        const v1 = await ctx.http.bearerGet("/v1/accounts", badAccess, { useJar: false });
        ctx.assert.problem(v1, 401, "MONACA_UNAUTHORIZED");

        const ui = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, badAccess, { useJar: false });
        ctx.assert.bearerChallenge(ui, 401, "invalid_token");

        const end = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(badId)}`,
          { useJar: false },
        );
        ctx.assert.problem(end, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F01-03",
    name: "JWT signed by an unknown ES256 keypair (foreign kid) is rejected",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const disc = asObj((await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false })).json);
      const foreign = await generateEs256KeyPair("unknown-kid");
      const fakeJwt = await signClientAssertion({
        clientId: asStr(disc.issuer),
        tokenEndpoint: "some-client",
        privateKey: foreign.privateKey,
        kid: foreign.kid,
      });
      const end = await ctx.http.get(
        `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(fakeJwt)}`,
        { useJar: false },
      );
      ctx.assert.problem(end, 400, "MONACA_INVALID_REQUEST");

      const ui = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, fakeJwt, { useJar: false });
      ctx.assert.bearerChallenge(ui, 401, "invalid_token");
    },
  },
  {
    id: "T2-F01-04",
    name: "Missing and malformed Bearer tokens are rejected cleanly on /v1 and /userinfo",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const noTokV1 = await ctx.http.get("/v1/accounts", { useJar: false });
      ctx.assert.problem(noTokV1, 401, "MONACA_UNAUTHORIZED");

      const badTokV1 = await ctx.http.bearerGet("/v1/accounts", "not-a-jwt", { useJar: false });
      ctx.assert.problem(badTokV1, 401, "MONACA_UNAUTHORIZED");

      const noTokUi = await ctx.http.get(`/t/${ctx.tenant}/oauth2/userinfo`, { useJar: false });
      ctx.assert.bearerChallenge(noTokUi, 401, "invalid_token");

      const badSchemeUi = await ctx.http.get(`/t/${ctx.tenant}/oauth2/userinfo`, {
        useJar: false,
        headers: { authorization: "Basic dXNlcjpwYXNz" },
      });
      ctx.assert.bearerChallenge(badSchemeUi, 401, "invalid_token");
    },
  },
  {
    id: "T2-F01-05",
    name: "Internal health endpoint rejects missing or wrong X-Monaca-Internal-Secret",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const missing = await ctx.http.get("/internal/health", { useJar: false });
      if (missing.status === 404) {
        ctx.skip("Origin does not expose /internal/* (gateway mode)");
      }
      ctx.assert.problem(missing, 401, "MONACA_UNAUTHORIZED");

      const wrong = await ctx.http.get("/internal/health", {
        useJar: false,
        headers: { "x-monaca-internal-secret": "wrong-internal-secret" },
      });
      ctx.assert.problem(wrong, 401, "MONACA_UNAUTHORIZED");
    },
  },

  // =========================================================================
  // F02: OAuth 2.1 Auth Code + PKCE + PAR + UserInfo + Introspect + Revoke + End-Session
  // =========================================================================
  {
    id: "T2-F02-01",
    name: "Authorize rejects unknown client_id and unregistered redirect_uri directly without redirecting",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const pkce = generatePkce();
      const badClient = await ctx.http.get(
        `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
          response_type: "code",
          client_id: ctx.fixtures.prefix("no-client"),
          redirect_uri: "http://127.0.0.1:59999/cb",
          scope: "openid",
          state: "s1",
          code_challenge: pkce.challenge,
          code_challenge_method: "S256",
        })}`,
        { useJar: false },
      );
      ctx.assert.problem(badClient, 400, "MONACA_INVALID_REQUEST");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f02-redir" });
      try {
        const badRedir = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: "https://evil.example.invalid/steal",
            scope: "openid",
            state: "s2",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          })}`,
          { useJar: false },
        );
        ctx.assert.problem(badRedir, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F02-02",
    name: "Token endpoint rejects bad PKCE verifier, replayed code, wrong client secret, and unsupported_grant_type",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f02-tok" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f02-tok" });
      try {
        const { interactionId, verifier } = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const s = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const code = extractCode(asStr(asObj(s.json).redirect_to));
        const basic = encodeBasic(client.clientId, client.secret!);

        const badPkce = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: "wrong-verifier-that-does-not-match-challenge-at-all",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(badPkce, 400, "invalid_grant");

        // Fresh code for valid exchange followed by replay
        const flow2 = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const s2 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const code2 = extractCode(asStr(asObj(s2.json).redirect_to));
        const ok = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code: code2,
            redirect_uri: client.redirectUri,
            code_verifier: flow2.verifier,
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(ok.status, 200);

        const replay = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code: code2,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(replay, 400, "invalid_grant");

        const badSecret = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "client_credentials", scope: "openid" },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, "wrong-secret") } },
        );
        ctx.assert.tokenError(badSecret, 401, "invalid_client");

        const badGrant = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "password" },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(badGrant, 400, "unsupported_grant_type");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F02-03",
    name: "Refresh token replay triggers family revocation and invalidates descendant refresh token",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f02-fam" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f02-fam" });
      try {
        const { refreshToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid offline_access",
        });
        const basic = encodeBasic(client.clientId, client.secret!);
        const r1 = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(r1.status, 200);
        const childRefresh = asStr(asObj(r1.json).refresh_token);

        // Replay old parent refresh token -> 400 invalid_grant + revokes entire family
        const replayParent = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(replayParent, 400, "invalid_grant");

        // Child refresh token is now also revoked!
        const useChild = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: childRefresh },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(useChild, 400, "invalid_grant");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F02-04",
    name: "PAR rejects unregistered redirect_uri, excessive scope, nested request_uri, and replayed request_uri",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "t2-f02-par",
        kind: "public",
        scopes: ["openid"],
      });
      try {
        const pkce = generatePkce();
        const badRedir = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: "http://127.0.0.1:59999/unregistered",
            scope: "openid",
            state: "p1",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(badRedir, 400, "invalid_request");

        const badScope = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid tools:write",
            state: "p2",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(badScope, 400, "invalid_scope");

        const nested = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid",
            state: "p3",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            request_uri: "urn:ietf:params:oauth:request_uri:nested",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(nested, 400, "invalid_request");

        const validPar = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid",
            state: "p4",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          },
          { useJar: false },
        );
        ctx.assert.equal(validPar.status, 201);
        const reqUri = asStr(asObj(validPar.json).request_uri);

        const firstUse = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?client_id=${encodeURIComponent(client.clientId)}&request_uri=${encodeURIComponent(reqUri)}`,
        );
        ctx.assert.equal(firstUse.status, 302);
        const secondUse = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?client_id=${encodeURIComponent(client.clientId)}&request_uri=${encodeURIComponent(reqUri)}`,
        );
        if (secondUse.status === 302) {
          ctx.assert.equal(new URL(secondUse.location!, ctx.baseUrl).searchParams.get("error"), "invalid_request");
        } else {
          ctx.assert.problem(secondUse, 400, "MONACA_INVALID_REQUEST");
        }
      } finally {
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F02-05",
    name: "UserInfo rejects missing openid scope (403 insufficient_scope) and revoked token (401); end-session rejects unregistered redirect",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "t2-f02-ui",
        scopes: ["openid", "profile", "tools:read"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f02-ui" });
      try {
        // adminToken has monaca:admin without openid -> 403 insufficient_scope on /userinfo
        const noOpenid = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, adminToken, { useJar: false });
        ctx.assert.bearerChallenge(noOpenid, 403, "insufficient_scope");

        const { accessToken, idToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile",
        });
        await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/revoke`,
          { token: accessToken, token_type_hint: "access_token" },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.secret!) } },
        );
        const afterRevoke = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.bearerChallenge(afterRevoke, 401, "invalid_token");

        const badLogout = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?${new URLSearchParams({
            id_token_hint: idToken,
            post_logout_redirect_uri: "https://evil.example.invalid/out",
          })}`,
          { useJar: false },
        );
        ctx.assert.problem(badLogout, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F03: RFC 9449 DPoP Sender-Constrained Tokens & Replay Protection
  // =========================================================================
  {
    id: "T2-F03-01",
    name: "dpop_jkt-bound auth code rejects missing or mismatched-key DPoP proof at /token",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f03-jkt" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f03-jkt" });
      const k1 = await generateEs256KeyPair("dpop-k1");
      const k2 = await generateEs256KeyPair("dpop-k2");
      try {
        const { interactionId, verifier } = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
          dpopJkt: k1.jkt,
        });
        const s = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const code = extractCode(asStr(asObj(s.json).redirect_to));
        const basic = encodeBasic(client.clientId, client.secret!);

        const noProof = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "authorization_code", code, redirect_uri: client.redirectUri, code_verifier: verifier },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(noProof, 400, "invalid_dpop_proof");

        // Note: code was not consumed on DPoP mismatch or test with fresh code + wrong key
        const flow2 = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
          dpopJkt: k1.jkt,
        });
        const s2 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const code2 = extractCode(asStr(asObj(s2.json).redirect_to));
        const wrongKeyProof = await buildDpopProof({
          method: "POST",
          url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: k2.privateKey,
          publicJwk: k2.publicJwk,
        });
        const wrongKey = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "authorization_code", code: code2, redirect_uri: client.redirectUri, code_verifier: flow2.verifier },
          { useJar: false, headers: { authorization: basic, dpop: wrongKeyProof } },
        );
        ctx.assert.tokenError(wrongKey, 400, "invalid_dpop_proof");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F03-02",
    name: "Replaying the same DPoP proof jti is rejected on /token and /userinfo",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f03-rep" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f03-rep" });
      const dpopKey = await generateEs256KeyPair("dpop-rep");
      try {
        const { accessToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
        });
        const uiUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;
        const proof = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken,
        });
        const ok = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, proof, {
          useJar: false,
        });
        ctx.assert.equal(ok.status, 200);

        const replayUi = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, proof, {
          useJar: false,
        });
        ctx.assert.bearerChallenge(replayUi, 401, "invalid_dpop_proof");

        // Token endpoint DPoP jti replay
        const tokUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const tokProof = await buildDpopProof({
          method: "POST",
          url: tokUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
        });
        const flow = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const s = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const code = extractCode(asStr(asObj(s.json).redirect_to));
        const basic = encodeBasic(client.clientId, client.secret!);
        const firstTok = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "authorization_code", code, redirect_uri: client.redirectUri, code_verifier: flow.verifier },
          { useJar: false, headers: { authorization: basic, dpop: tokProof } },
        );
        ctx.assert.equal(firstTok.status, 200);

        const replayTok = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "authorization_code", code: "x", redirect_uri: client.redirectUri, code_verifier: "y" },
          { useJar: false, headers: { authorization: basic, dpop: tokProof } },
        );
        ctx.assert.tokenError(replayTok, 400, "invalid_dpop_proof");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F03-03",
    name: "DPoP-bound access_token rejects plain Bearer header and wrong-key DPoP proof at /userinfo",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f03-wk" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f03-wk" });
      const k1 = await generateEs256KeyPair("dpop-bind");
      const k2 = await generateEs256KeyPair("dpop-other");
      try {
        const { accessToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey: k1,
        });
        const noDpop = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.bearerChallenge(noDpop, 401, "invalid_token");

        const wrongProof = await buildDpopProof({
          method: "GET",
          url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`,
          privateKey: k2.privateKey,
          publicJwk: k2.publicJwk,
          accessToken,
        });
        const wrongRes = await ctx.http.dpopRequest(
          "GET",
          `/t/${ctx.tenant}/oauth2/userinfo`,
          accessToken,
          wrongProof,
          { useJar: false },
        );
        ctx.assert.bearerChallenge(wrongRes, 401, "invalid_token");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F03-04",
    name: "DPoP proof with wrong htm, htu, or ath is rejected at /userinfo with invalid_dpop_proof",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f03-claims" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f03-claims" });
      const dpopKey = await generateEs256KeyPair("dpop-claims");
      try {
        const { accessToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
        });
        const uiUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;

        const badHtm = await buildDpopProof({
          method: "POST",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken,
        });
        ctx.assert.bearerChallenge(
          await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, badHtm, { useJar: false }),
          401,
          "invalid_dpop_proof",
        );

        const badHtu = await buildDpopProof({
          method: "GET",
          url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken,
        });
        ctx.assert.bearerChallenge(
          await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, badHtu, { useJar: false }),
          401,
          "invalid_dpop_proof",
        );

        const badAth = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken: "different-access-token-value",
        });
        ctx.assert.bearerChallenge(
          await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, badAth, { useJar: false }),
          401,
          "invalid_dpop_proof",
        );
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F03-05",
    name: "Refreshing a DPoP-bound refresh_token without proof or with mismatched key fails with invalid_dpop_proof",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f03-ref" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f03-ref" });
      const k1 = await generateEs256KeyPair("dpop-r1");
      const k2 = await generateEs256KeyPair("dpop-r2");
      try {
        const { refreshToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid offline_access",
          dpopKey: k1,
        });
        const basic = encodeBasic(client.clientId, client.secret!);

        const noProof = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(noProof, 400, "invalid_dpop_proof");

        const wrongProof = await buildDpopProof({
          method: "POST",
          url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: k2.privateKey,
          publicJwk: k2.publicJwk,
        });
        const wrongRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: basic, dpop: wrongProof } },
        );
        ctx.assert.tokenError(wrongRes, 400, "invalid_dpop_proof");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F04: Hosted Interaction Auth & Account Self-Service
  // =========================================================================
  {
    id: "T2-F04-01",
    name: "Wrong password, unknown user, and disabled account fail with MONACA_INVALID_CREDENTIALS and revoke tokens",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f04-cred" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f04-cred" });
      try {
        const { accessToken, refreshToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid offline_access",
        });

        const flow1 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        const wrongPw = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: "wrong-password-123" },
        );
        ctx.assert.problem(wrongPw, 401, "MONACA_INVALID_CREDENTIALS");

        const unknownEmail = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: ctx.fixtures.email("nonexistent"), password: "wrong-password-123" },
        );
        ctx.assert.problem(unknownEmail, 401, "MONACA_INVALID_CREDENTIALS");

        const disable = await ctx.http.patchJson(
          `/v1/accounts/${encodeURIComponent(account.id)}`,
          { state: "disabled" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(disable.status, 200);

        const disabledLogin = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.problem(disabledLogin, 401, "MONACA_INVALID_CREDENTIALS");

        const disabledUi = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.bearerChallenge(disabledUi, 401, "invalid_token");

        const disabledRef = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.secret!) } },
        );
        ctx.assert.tokenError(disabledRef, 400, "invalid_grant");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F04-02",
    name: "Disabled sign-in-experience switches enforce MONACA_*_DISABLED and reject disabling all methods",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f04-sw" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f04-sw" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "sie-switches",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-experience", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  sign_up_enabled: snap.sign_up_enabled,
                  password_sign_in_enabled: snap.password_sign_in_enabled,
                  email_code_sign_in_enabled: snap.email_code_sign_in_enabled,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            const disablePw = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { sign_up_enabled: false, password_sign_in_enabled: false, email_code_sign_in_enabled: true },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(disablePw.status, 200);

            const flow = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
            const su = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-up`,
              { email: ctx.fixtures.email("blocked-su") },
            );
            ctx.assert.problem(su, 403, "MONACA_SIGN_UP_DISABLED");

            const pw = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
              { email: account.email, password: account.password },
            );
            ctx.assert.problem(pw, 403, "MONACA_PASSWORD_SIGN_IN_DISABLED");

            const bothOff = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { password_sign_in_enabled: false, email_code_sign_in_enabled: false },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(bothOff, 400, "MONACA_INVALID_REQUEST");

            const disableCode = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { password_sign_in_enabled: true, email_code_sign_in_enabled: false },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(disableCode.status, 200);
            const ec = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in/code`,
              { email: account.email },
            );
            ctx.assert.problem(ec, 403, "MONACA_EMAIL_CODE_SIGN_IN_DISABLED");
          },
        );
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F04-03",
    name: "Weak password policy, duplicate username, and duplicate email return exact MONACA error codes",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f04-pol" });
      const a1 = await createTempAccount(ctx, adminToken, { label: "t2-f04-p1" });
      const a2 = await createTempAccount(ctx, adminToken, { label: "t2-f04-p2" });
      const sharedUsername = ctx.fixtures.username("dupuser");
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "pw-policy",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-experience", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  password_min_length: snap.password_min_length,
                  password_min_character_types: snap.password_min_character_types,
                  password_rejected_words: snap.password_rejected_words,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              {
                password_min_length: 12,
                password_min_character_types: 3,
                password_rejected_words: ["monaca"],
              },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            const tooShort = await ctx.http.postJson(
              "/v1/accounts",
              { email: ctx.fixtures.email("weak1"), display_name: "W1", password: "Ab1!short" },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(tooShort, 400, "MONACA_WEAK_PASSWORD");

            const bannedWord = await ctx.http.postJson(
              "/v1/accounts",
              { email: ctx.fixtures.email("weak2"), display_name: "W2", password: "Monaca!Strong99" },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(bannedWord, 400, "MONACA_WEAK_PASSWORD");
          },
        );

        await signInCodeAndExchange(ctx, { client, email: a1.email, password: a1.password });
        ctx.assert.equal(
          (await ctx.http.patchJson(`/t/${ctx.tenant}/account`, { username: sharedUsername })).status,
          200,
        );

        ctx.http.jar.clear();
        await signInCodeAndExchange(ctx, { client, email: a2.email, password: a2.password });
        const dupUser = await ctx.http.patchJson(`/t/${ctx.tenant}/account`, {
          username: sharedUsername.toUpperCase(),
        });
        ctx.assert.problem(dupUser, 409, "MONACA_USERNAME_TAKEN");

        const dupEmail = await ctx.http.postJson(`/t/${ctx.tenant}/account/email`, { email: a1.email });
        ctx.assert.problem(dupEmail, 409, "MONACA_EMAIL_TAKEN");

        const sameEmail = await ctx.http.postJson(`/t/${ctx.tenant}/account/email`, { email: a2.email });
        ctx.assert.problem(sameEmail, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteTempAccount(ctx, adminToken, a1);
        await deleteTempAccount(ctx, adminToken, a2);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F04-04",
    name: "Interaction abort/consumed/not-found and consent unknown-scope/deny return exact envelopes",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "t2-f04-int",
        isThirdParty: true,
        scopes: ["openid", "profile"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f04-int" });
      try {
        const missingInt = await ctx.http.get(`/t/${ctx.tenant}/interaction/int_does_not_exist`);
        ctx.assert.problem(missingInt, 404, "MONACA_INTERACTION_NOT_FOUND");

        const flow1 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        const abortRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/abort`,
          {},
        );
        ctx.assert.equal(abortRes.status, 200);
        ctx.assert.equal(new URL(asStr(asObj(abortRes.json).redirect_to)).searchParams.get("error"), "access_denied");

        const reused = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.problem(reused, 409, "MONACA_INTERACTION_CONSUMED");

        const flow2 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const badScopeConsent = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/consent`,
          { decision: "allow", allowed_scopes: ["tools:write"] },
        );
        ctx.assert.problem(badScopeConsent, 400, "MONACA_INVALID_REQUEST");

        const denyConsent = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/consent`,
          { decision: "deny" },
        );
        ctx.assert.equal(denyConsent.status, 200);
        ctx.assert.equal(new URL(asStr(asObj(denyConsent.json).redirect_to)).searchParams.get("error"), "access_denied");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F04-05",
    name: "Wrong verification codes, replayed magic link, and bad current password are rejected",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f04-ver" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f04-ver" });
      try {
        const flow = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in/code`,
          { email: account.email },
        );
        const wrongCode = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in/code/verify`,
          { email: account.email, code: "000000" },
        );
        ctx.assert.problem(wrongCode, 401, "MONACA_INVALID_VERIFICATION_CODE");

        const flowLink = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flowLink.interactionId)}/sign-in/link`,
          { email: account.email },
        );
        const mailRes = await ctx.http.get(
          `/internal/mail?${new URLSearchParams({ tenant: ctx.tenant, to: account.email, purpose: "sign_in_link" })}`,
          { useJar: false, headers: { "x-monaca-internal-secret": ctx.internalSecret } },
        );
        const linkUrl = asStr(asObj(asObj(mailRes.json).payload).url);
        const firstUse = await ctx.http.get(linkUrl);
        ctx.assert.equal(firstUse.status, 302);
        const replayLink = await ctx.http.get(linkUrl);
        ctx.assert.problem(replayLink, 401, "MONACA_INVALID_VERIFICATION_CODE");

        const wrongPw = await ctx.http.postJson(`/t/${ctx.tenant}/account/password`, {
          current_password: "wrong-current-password",
          new_password: "Valid!NewPassword123",
        });
        ctx.assert.problem(wrongPw, 401, "MONACA_INVALID_CREDENTIALS");

        await ctx.http.postJson(`/t/${ctx.tenant}/account/deletion`, {});
        const badDel = await ctx.http.postJson(`/t/${ctx.tenant}/account/deletion/confirm`, { code: "000000" });
        ctx.assert.problem(badDel, 401, "MONACA_INVALID_VERIFICATION_CODE");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F05: MFA & Brute-Force / Rate-Limit Lockout
  // =========================================================================
  {
    id: "T2-F05-01",
    name: "Wrong TOTP code returns 401 MONACA_INVALID_VERIFICATION_CODE and duplicate enrollment returns 409 MONACA_MFA_ALREADY_ENABLED",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f05-totp" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f05-totp" });
      try {
        await signInCodeAndExchange(ctx, { client, email: account.email, password: account.password });
        const enr = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        const secret = asStr(asObj(enr.json).secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });

        const dupEnroll = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.problem(dupEnroll, 409, "MONACA_MFA_ALREADY_ENABLED");

        ctx.http.jar.clear();
        const flow = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const badCode = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/mfa/verify`,
          { code: "000000", factor: "totp" },
        );
        ctx.assert.problem(badCode, 401, "MONACA_INVALID_VERIFICATION_CODE");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F05-02",
    name: "Backup code wrong guess and single-use replay both fail with MONACA_INVALID_VERIFICATION_CODE",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f05-bak" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f05-bak" });
      try {
        await signInCodeAndExchange(ctx, { client, email: account.email, password: account.password });
        const enr = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        const secret = asStr(asObj(enr.json).secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });
        const gen = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/backup-codes`, {});
        const usedCode = (asObj(gen.json).codes as string[])[0]!;

        ctx.http.jar.clear();
        const flow1 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const badBak = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/mfa/verify`,
          { code: "zzzzz-zzzzz", factor: "backup_code" },
        );
        ctx.assert.problem(badBak, 401, "MONACA_INVALID_VERIFICATION_CODE");

        const okBak = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/mfa/verify`,
          { code: usedCode, factor: "backup_code" },
        );
        ctx.assert.equal(okBak.status, 200);

        ctx.http.jar.clear();
        const flow2 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const replayBak = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/mfa/verify`,
          { code: usedCode, factor: "backup_code" },
        );
        ctx.assert.problem(replayBak, 401, "MONACA_INVALID_VERIFICATION_CODE");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F05-03",
    name: "Account lockout triggers 429 MONACA_ACCOUNT_LOCKED after threshold wrong passwords",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f05-lock" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f05-lock" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "lockout-cfg",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-experience", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  login_lockout_threshold: snap.login_lockout_threshold,
                  login_lockout_duration_secs: snap.login_lockout_duration_secs,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            ctx.assert.equal(
              (
                await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { login_lockout_threshold: 2, login_lockout_duration_secs: 60 },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                )
              ).status,
              200,
            );

            const flow = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
            for (let i = 0; i < 2; i++) {
              const failRes = await ctx.http.postJson(
                `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
                { email: account.email, password: "bad-password-1" },
              );
              ctx.assert.problem(failRes, 401, "MONACA_INVALID_CREDENTIALS");
            }
            const locked = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
              { email: account.email, password: account.password },
            );
            ctx.assert.problem(locked, 429, "MONACA_ACCOUNT_LOCKED");
          },
        );
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F05-04",
    name: "Rate limit exhaustion returns 429 MONACA_TOO_MANY_ATTEMPTS + Retry-After and invalid patches return 400",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f05-rl", scopes: ["openid"] });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "rl-exhaust",
            get: async () => {
              const r = await ctx.http.get("/v1/rate-limits", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              const items = Array.isArray(snap.items) ? snap.items : [];
              await ctx.http.patchJson(
                "/v1/rate-limits",
                { items },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            const badEp = await ctx.http.patchJson(
              "/v1/rate-limits",
              { items: [{ endpoint: "bogus", limit: 5, window_secs: 60 }] },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(badEp, 400, "MONACA_INVALID_REQUEST");

            const badLim = await ctx.http.patchJson(
              "/v1/rate-limits",
              { items: [{ endpoint: "token", limit: 0, window_secs: 60 }] },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(badLim, 400, "MONACA_INVALID_REQUEST");

            ctx.assert.equal(
              (
                await ctx.http.patchJson(
                  "/v1/rate-limits",
                  { items: [{ endpoint: "token", client_id: client.clientId, limit: 2, window_secs: 60 }] },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                )
              ).status,
              200,
            );

            const basic = encodeBasic(client.clientId, client.secret!);
            for (let i = 0; i < 2; i++) {
              const ok = await ctx.http.postForm(
                `/t/${ctx.tenant}/oauth2/token`,
                { grant_type: "client_credentials", scope: "openid" },
                { useJar: false, headers: { authorization: basic } },
              );
              ctx.assert.equal(ok.status, 200);
            }
            const limited = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              { grant_type: "client_credentials", scope: "openid" },
              { useJar: false, headers: { authorization: basic } },
            );
            ctx.assert.problem(limited, 429, "MONACA_TOO_MANY_ATTEMPTS");
            const retryAfter = Number(limited.headers.get("retry-after"));
            ctx.assert.ok(Number.isInteger(retryAfter) && retryAfter > 0, "Expected positive integer Retry-After");
          },
        );
      } finally {
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F05-05",
    name: "Passkey sign-in disabled returns 403 MONACA_PASSKEY_SIGN_IN_DISABLED and invalid MFA policy returns 400",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f05-pk" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "pk-mfa-switch",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-experience", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  passkey_sign_in_enabled: snap.passkey_sign_in_enabled,
                  mfa_enabled: snap.mfa_enabled,
                  mfa_policy: snap.mfa_policy,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            const badMfa = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { mfa_enabled: false, mfa_policy: "mandatory" },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.problem(badMfa, 400, "MONACA_INVALID_REQUEST");

            ctx.assert.equal(
              (
                await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { passkey_sign_in_enabled: false },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                )
              ).status,
              200,
            );
            const flow = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
            const pkOpts = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in/passkey/options`,
              {},
            );
            ctx.assert.problem(pkOpts, 403, "MONACA_PASSKEY_SIGN_IN_DISABLED");
          },
        );
      } finally {
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F06: Multi-Tenancy, Orgs, Invitations, Tenant/Org RBAC, Quota & Lifecycle
  // =========================================================================
  {
    id: "T2-F06-01",
    name: "Duplicate roles, orgs, org roles, domains, invitations, clients, and resources return 409 MONACA_*",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const roleName = ctx.fixtures.prefix("duprole");
      const orgSlug = ctx.fixtures.prefix("duporg").slice(0, 28).replace(/-+$/, "");
      const orgRoleName = ctx.fixtures.prefix("duporole");
      const domain = `${orgSlug}.e2e.test`;
      const invEmail = ctx.fixtures.email("dupinv");
      const resUrl = `https://api-${orgSlug}.e2e.test/v1`;
      const client = await createTempClient(ctx, adminToken, { label: "t2-f06-dupcli" });

      let roleId: string | undefined;
      let orgId: string | undefined;
      let orgRoleId: string | undefined;
      let resId: string | undefined;
      try {
        const dupCli = await ctx.http.postJson(
          "/v1/clients",
          { client_id: client.clientId, name: "Dup", kind: "public", redirect_uris: [client.redirectUri], scopes: ["openid"] },
          { useJar: false, headers: h },
        );
        ctx.assert.problem(dupCli, 409, "MONACA_CLIENT_EXISTS");

        const r1 = await ctx.http.postJson("/v1/roles", { name: roleName, permissions: ["tools:read"] }, { useJar: false, headers: h });
        ctx.assert.equal(r1.status, 201);
        roleId = asStr(asObj(r1.json).id);
        ctx.assert.problem(
          await ctx.http.postJson("/v1/roles", { name: roleName, permissions: [] }, { useJar: false, headers: h }),
          409,
          "MONACA_ROLE_EXISTS",
        );

        const orgRes = await ctx.http.postJson("/v1/orgs", { slug: orgSlug }, { useJar: false, headers: h });
        ctx.assert.equal(orgRes.status, 201);
        orgId = asStr(asObj(orgRes.json).id);
        ctx.assert.problem(await ctx.http.postJson("/v1/orgs", { slug: orgSlug }, { useJar: false, headers: h }), 409, "MONACA_ORG_EXISTS");

        const or1 = await ctx.http.postJson(
          `/v1/orgs/${orgSlug}/roles`,
          { name: orgRoleName, scopes: ["tools:read"] },
          { useJar: false, headers: h },
        );
        ctx.assert.equal(or1.status, 201);
        orgRoleId = asStr(asObj(or1.json).id);
        ctx.assert.problem(
          await ctx.http.postJson(`/v1/orgs/${orgSlug}/roles`, { name: orgRoleName, scopes: ["tools:read"] }, { useJar: false, headers: h }),
          409,
          "MONACA_ORG_ROLE_EXISTS",
        );

        ctx.assert.equal((await ctx.http.postJson(`/v1/orgs/${orgSlug}/email-domains`, { domain }, { useJar: false, headers: h })).status, 201);
        ctx.assert.problem(
          await ctx.http.postJson(`/v1/orgs/${orgSlug}/email-domains`, { domain }, { useJar: false, headers: h }),
          409,
          "MONACA_DOMAIN_EXISTS",
        );

        ctx.assert.equal((await ctx.http.postJson(`/v1/orgs/${orgSlug}/invitations`, { email: invEmail }, { useJar: false, headers: h })).status, 201);
        ctx.assert.problem(
          await ctx.http.postJson(`/v1/orgs/${orgSlug}/invitations`, { email: invEmail }, { useJar: false, headers: h }),
          409,
          "MONACA_INVITATION_EXISTS",
        );

        const rs1 = await ctx.http.postJson(
          "/v1/resources",
          { name: "R1", identifier: resUrl, scopes: ["tools:read"] },
          { useJar: false, headers: h },
        );
        ctx.assert.equal(rs1.status, 201);
        resId = asStr(asObj(rs1.json).id);
        ctx.assert.problem(
          await ctx.http.postJson("/v1/resources", { name: "R2", identifier: resUrl, scopes: ["tools:read"] }, { useJar: false, headers: h }),
          409,
          "MONACA_RESOURCE_EXISTS",
        );
      } finally {
        if (resId) await ctx.http.delete(`/v1/resources/${encodeURIComponent(resId)}`, { useJar: false, headers: h });
        if (orgRoleId) await ctx.http.delete(`/v1/orgs/${orgSlug}/roles/${encodeURIComponent(orgRoleId)}`, { useJar: false, headers: h });
        if (orgId) await ctx.http.patchJson(`/v1/orgs/${encodeURIComponent(orgId)}`, { state: "archived" }, { useJar: false, headers: h });
        if (roleId) await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, { useJar: false, headers: h });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F06-02",
    name: "Account quota cap enforces 403 MONACA_QUOTA_EXCEEDED and rejects invalid usage patches",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      await ctx.fixtures.withSnapshot(
        {
          label: "quota-cap",
          get: async () => {
            const r = await ctx.http.get("/v1/usage", { useJar: false, headers: h });
            ctx.assert.equal(r.status, 200);
            return asObj(r.json);
          },
          restore: async (snap) => {
            const q = asObj(snap.users).quota;
            await ctx.http.patchJson("/v1/usage", { max_accounts: typeof q === "number" ? q : null }, { useJar: false, headers: h });
          },
        },
        async (snap) => {
          ctx.assert.problem(await ctx.http.patchJson("/v1/usage", {}, { useJar: false, headers: h }), 400, "MONACA_INVALID_REQUEST");
          ctx.assert.problem(
            await ctx.http.patchJson("/v1/usage", { max_accounts: -1 }, { useJar: false, headers: h }),
            400,
            "MONACA_INVALID_REQUEST",
          );

          const total = asObj(snap.users).total as number;
          ctx.assert.equal(
            (await ctx.http.patchJson("/v1/usage", { max_accounts: total }, { useJar: false, headers: h })).status,
            200,
          );
          const overQuota = await ctx.http.postJson(
            "/v1/accounts",
            { email: ctx.fixtures.email("overquota"), display_name: "Over", password: "Valid!Password99" },
            { useJar: false, headers: h },
          );
          ctx.assert.problem(overQuota, 403, "MONACA_QUOTA_EXCEEDED");
        },
      );
    },
  },
  {
    id: "T2-F06-03",
    name: "Unprivileged user scope request & non-member org sign-in fail with 403 MONACA_INSUFFICIENT_SCOPE; archived org rejects authorize",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const slug = ctx.fixtures.prefix("t2-f06-org").slice(0, 28);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f06-scp", scopes: ["openid", "tools:read"] });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f06-scp" });
      try {
        ctx.assert.equal((await ctx.http.postJson("/v1/orgs", { slug }, { useJar: false, headers: h })).status, 201);

        const flow1 = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid tools:read",
          organization: ctx.org,
        });
        const noRole = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.problem(noRole, 403, "MONACA_INSUFFICIENT_SCOPE");

        const flow2 = await startAuth(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          organization: slug,
        });
        const notMember = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.problem(notMember, 403, "MONACA_INSUFFICIENT_SCOPE");

        ctx.assert.equal((await ctx.http.patchJson(`/v1/orgs/${slug}`, { state: "archived" }, { useJar: false, headers: h })).status, 200);
        const memArchived = await ctx.http.get(`/v1/orgs/${slug}/members`, { useJar: false, headers: h });
        ctx.assert.problem(memArchived, 404, "MONACA_NOT_FOUND");

        const pkce = generatePkce();
        const authArchived = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid",
            state: "arch1",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            organization: slug,
          })}`,
        );
        ctx.assert.equal(authArchived.status, 302);
        ctx.assert.equal(new URL(authArchived.location!, ctx.baseUrl).searchParams.get("error"), "invalid_request");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F06-04",
    name: "Account deletion without ?confirm, tenant suspended API patch, and archiving default org all fail cleanly",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f06-del" });
      try {
        const noConfirm = await ctx.http.delete(`/v1/accounts/${encodeURIComponent(account.id)}`, { useJar: false, headers: h });
        ctx.assert.problem(noConfirm, 400, "MONACA_CONFIRMATION_REQUIRED");

        const suspendViaApi = await ctx.http.patchJson("/v1/tenant", { state: "suspended" }, { useJar: false, headers: h });
        ctx.assert.problem(suspendViaApi, 400, "MONACA_INVALID_REQUEST");

        const archiveDefaultOrg = await ctx.http.patchJson(`/v1/orgs/${ctx.org}`, { state: "archived" }, { useJar: false, headers: h });
        ctx.assert.problem(archiveDefaultOrg, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
      }
    },
  },
  {
    id: "T2-F06-05",
    name: "CLI-suspended and archived tenants reject token issuance with MONACA_TENANT_SUSPENDED and MONACA_TENANT_ARCHIVED",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { cli: true },
    run: async (ctx: TestContext) => {
      const slug = `neg-${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 4)}`.slice(0, 30);
      const adminEmail = `admin-${slug}@e2e.test`;
      const adminPassword = `Pw!${crypto.randomUUID().slice(0, 12)}Zz9`;
      const adminSecret = `sec-${crypto.randomUUID()}`;
      ctx.fixtures.registerCleanup(`archive temp tenant ${slug}`, async () => {
        await ctx.fixtures.runTenantCli(["tenant", "archive", "--slug", slug]);
      });

      const created = await ctx.fixtures.runTenantCli([
        "tenant",
        "create",
        "--slug",
        slug,
        "--admin-email",
        adminEmail,
        "--admin-password",
        adminPassword,
        "--admin-client-secret",
        adminSecret,
      ]);
      ctx.assert.equal(created.exitCode, 0, `tenant create failed: ${created.stderr || created.stdout}`);

      try {
        const susp = await ctx.fixtures.runTenantCli(["tenant", "suspend", "--slug", slug]);
        ctx.assert.equal(susp.exitCode, 0, `tenant suspend failed: ${susp.stderr || susp.stdout}`);
        const tokSusp = await ctx.http.postForm(
          `/t/${slug}/oauth2/token`,
          { grant_type: "client_credentials", scope: "monaca:admin" },
          { useJar: false, headers: { authorization: encodeBasic("monaca-admin", adminSecret) } },
        );
        ctx.assert.problem(tokSusp, 403, "MONACA_TENANT_SUSPENDED");

        const resm = await ctx.fixtures.runTenantCli(["tenant", "resume", "--slug", slug]);
        ctx.assert.equal(resm.exitCode, 0);

        const arch = await ctx.fixtures.runTenantCli(["tenant", "archive", "--slug", slug]);
        ctx.assert.equal(arch.exitCode, 0);
        const tokArch = await ctx.http.postForm(
          `/t/${slug}/oauth2/token`,
          { grant_type: "client_credentials", scope: "monaca:admin" },
          { useJar: false, headers: { authorization: encodeBasic("monaca-admin", adminSecret) } },
        );
        ctx.assert.problem(tokArch, 403, "MONACA_TENANT_ARCHIVED");
      } finally {
        await ctx.fixtures.runTenantCli(["tenant", "archive", "--slug", slug]);
      }
    },
  },

  // =========================================================================
  // F07: AI Agent Identity, Keys, Grants & Single-Hop Delegated Token
  // =========================================================================
  {
    id: "T2-F07-01",
    name: "Submitting a private JWK containing d to agent key registration returns 400 MONACA_PRIVATE_KEY_SUBMITTED",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f07-priv",
        scopes: ["tools:read"],
        resource: `${ctx.baseUrl}/mcp/demo`,
      });
      try {
        const res = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(setup.agentId)}/keys`,
          {
            public_jwk: { ...setup.keyPair.publicJwk, d: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
            alg: "ES256",
            kid: "bad-priv-kid",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.problem(res, 400, "MONACA_PRIVATE_KEY_SUBMITTED");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F07-02",
    name: "Revoked agent grant returns 409 MONACA_GRANT_REVOKED at /oauth2/token",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f07-rev",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const del = await ctx.http.delete(
          `/v1/orgs/${ctx.org}/grants/${encodeURIComponent(setup.grantId)}`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(del.status, 204);

        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
          },
          { useJar: false },
        );
        ctx.assert.problem(tokRes, 409, "MONACA_GRANT_REVOKED");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F07-03",
    name: "Agent token request widening scope or mismatching grant.resource fails with 400 invalid_scope",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f07-wide",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const a1 = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const widened = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:write",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a1,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(widened, 400, "invalid_scope");

        const a2 = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const badRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource: `${ctx.baseUrl}/other-resource`,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a2,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(badRes, 400, "invalid_scope");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F07-04",
    name: "Agent rejects Basic auth, non-client_credentials grant_type, wrong aud, and revoked key assertion",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f07-auth",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const basicAttempt = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
          },
          { useJar: false, headers: { authorization: encodeBasic(setup.agentId, "not-valid") } },
        );
        ctx.assert.tokenError(basicAttempt, 401, "invalid_client");

        const badAudAssertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const badAud = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: badAudAssertion,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(badAud, 401, "invalid_client");

        const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const validAssertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const wrongGrantType = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code: "x",
            redirect_uri: "http://127.0.0.1/cb",
            client_id: setup.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: validAssertion,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(wrongGrantType, 400, "unauthorized_client");

        await ctx.http.delete(
          `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(setup.agentId)}/keys/${encodeURIComponent(setup.keyId)}`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        const revAssertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const revKey = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: revAssertion,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(revKey, 401, "invalid_client");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F07-05",
    name: "Delegated agent token is rejected on /v1 management API and non-member owner_account_id is rejected",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const nonMember = await createTempAccount(ctx, adminToken, { label: "t2-f07-nonmem" });
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f07-mgmt",
        scopes: ["tools:read"],
        resource: `${ctx.baseUrl}/v1`,
      });
      try {
        const badOwner = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents`,
          { name: ctx.fixtures.prefix("badown"), owner_account_id: nonMember.id },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.problem(badOwner, 400, "MONACA_INVALID_REQUEST");

        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource: `${ctx.baseUrl}/v1`,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200);
        const agentToken = asStr(asObj(tokRes.json).access_token);

        const v1Res = await ctx.http.bearerGet("/v1/accounts", agentToken, { useJar: false });
        ctx.assert.problem(v1Res, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await setup.cleanup();
        await deleteTempAccount(ctx, adminToken, nonMember);
      }
    },
  },

  // =========================================================================
  // F08: JCS + SHA-256 Dual Audit Chains & Verify Endpoint
  // =========================================================================
  {
    id: "T2-F08-01",
    name: "Tenant audit rejects from >= to time range with 400 MONACA_INVALID_REQUEST",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const t1 = "2026-11-27T12:00:00Z";
      const t0 = "2026-11-27T11:00:00Z";
      const res = await ctx.http.get(
        `/v1/audit?${new URLSearchParams({ from: t1, to: t0 })}`,
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");

      const equalRange = await ctx.http.get(
        `/v1/audit?${new URLSearchParams({ from: t1, to: t1 })}`,
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(equalRange, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F08-02",
    name: "Tenant audit rejects malformed RFC 3339 timestamps and >200-char filter strings",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };

      const badFrom = await ctx.http.get("/v1/audit?from=not-a-timestamp", { useJar: false, headers: h });
      ctx.assert.problem(badFrom, 400, "MONACA_INVALID_REQUEST");

      const badTo = await ctx.http.get("/v1/audit?to=2026-99-99", { useJar: false, headers: h });
      ctx.assert.problem(badTo, 400, "MONACA_INVALID_REQUEST");

      const longAction = "a".repeat(201);
      const tooLong = await ctx.http.get(`/v1/audit?action=${longAction}`, { useJar: false, headers: h });
      ctx.assert.problem(tooLong, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F08-03",
    name: "Org audit rejects malformed grant_id (400) and unknown org (404)",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };

      const badGrant = await ctx.http.get(`/v1/orgs/${ctx.org}/audit?grant_id=not-a-grant-id`, {
        useJar: false,
        headers: h,
      });
      ctx.assert.problem(badGrant, 400, "MONACA_INVALID_REQUEST");

      const missingOrg = await ctx.http.get(`/v1/orgs/${ctx.fixtures.prefix("missing-org")}/audit`, {
        useJar: false,
        headers: h,
      });
      ctx.assert.problem(missingOrg, 404, "MONACA_NOT_FOUND");
    },
  },
  {
    id: "T2-F08-04",
    name: "Audit endpoints reject missing token (401) and ordinary user lacking management:read (403)",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const noTok = await ctx.http.get("/v1/audit", { useJar: false });
      ctx.assert.problem(noTok, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "t2-f08-guard" });
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f08-guard" });
      try {
        const { accessToken } = await signInCodeAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile",
        });
        const tAud = await ctx.http.bearerGet("/v1/audit", accessToken, { useJar: false });
        ctx.assert.problem(tAud, 403, "MONACA_INSUFFICIENT_SCOPE");

        const oVer = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, accessToken, { useJar: false });
        ctx.assert.problem(oVer, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F08-05",
    name: "Partial org audit verify prefix reports head_mismatch and tenant audit clamps limit bounds without mutating head",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };

      // Ensure org has at least 2 events so from=1&to=1 is a strict prefix
      const account = await createTempAccount(ctx, adminToken, { label: "t2-f08-seq" });
      try {
        await ctx.http.postJson(`/v1/orgs/${ctx.org}/members`, { account_id: account.id, role: "member" }, { useJar: false, headers: h });
        await ctx.http.delete(`/v1/orgs/${ctx.org}/members/${encodeURIComponent(account.id)}`, { useJar: false, headers: h });

        const orgList = asObj((await ctx.http.get(`/v1/orgs/${ctx.org}/audit?limit=1`, { useJar: false, headers: h })).json);
        const orgHeadSeq = asObj(orgList.head).seq as number;
        if (orgHeadSeq > 1) {
          const prefixVerify = await ctx.http.get(`/v1/orgs/${ctx.org}/audit/verify?from=1&to=1`, {
            useJar: false,
            headers: h,
          });
          ctx.assert.equal(prefixVerify.status, 200);
          const vBody = asObj(prefixVerify.json);
          ctx.assert.equal(vBody.valid, false);
          ctx.assert.equal(asObj(vBody.first_broken).reason, "head_mismatch");
        }

        const rLow = await ctx.http.get("/v1/audit?limit=0", { useJar: false, headers: h });
        const rHigh = await ctx.http.get("/v1/audit?limit=999", { useJar: false, headers: h });
        ctx.assert.equal(asObj(rLow.json).limit, 1);
        ctx.assert.equal(asObj(rHigh.json).limit, 200);
        ctx.assert.equal(asObj(asObj(rHigh.json).head).seq, asObj(asObj(rLow.json).head).seq);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
      }
    },
  },

  // =========================================================================
  // F09: Gateway BFF (/bff/*) & MCP Resource Guard (/mcp/demo)
  // =========================================================================
  {
    id: "T2-F09-01",
    name: "Gateway BFF /bff/api/* without session cookie returns 401 MONACA_UNAUTHENTICATED",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/bff/api/accounts");
      if (res.status === 404) {
        ctx.skip("Origin does not mount /bff/*");
      }
      ctx.assert.problem(res, 401, "MONACA_UNAUTHENTICATED");
    },
  },
  {
    id: "T2-F09-02",
    name: "Gateway BFF /bff/callback with unknown state returns 400 MONACA_LOGIN_STATE_INVALID",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/bff/callback?state=invalid-csrf-state&code=fake-code");
      if (res.status === 404) {
        ctx.skip("Origin does not mount /bff/*");
      }
      ctx.assert.problem(res, 400, "MONACA_LOGIN_STATE_INVALID");
    },
  },
  {
    id: "T2-F09-03",
    name: "MCP /mcp/demo rejects missing token (401 MONACA_TOKEN_MISSING) and malformed token (401 MONACA_TOKEN_MALFORMED)",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const missing = await ctx.http.postJson(
        "/mcp/demo",
        { jsonrpc: "2.0", id: "1", method: "tools/call", params: { name: "list_notes", arguments: {} } },
        { useJar: false, headers: { accept: "application/json, text/event-stream" } },
      );
      if (missing.status === 404) {
        ctx.skip("Origin does not mount /mcp/demo");
      }
      ctx.assert.problem(missing, 401, "MONACA_TOKEN_MISSING");
      ctx.assert.includes(missing.headers.get("www-authenticate") ?? "", "resource_metadata=");

      const malformed = await ctx.http.postJson(
        "/mcp/demo",
        { jsonrpc: "2.0", id: "2", method: "tools/call", params: { name: "list_notes", arguments: {} } },
        {
          useJar: false,
          headers: {
            accept: "application/json, text/event-stream",
            authorization: "Bearer not.a.jwt",
          },
        },
      );
      ctx.assert.problem(malformed, 401, "MONACA_TOKEN_MALFORMED");
      ctx.assert.bearerChallenge(malformed, 401, "invalid_token");
    },
  },
  {
    id: "T2-F09-04",
    name: "MCP resource guard rejects delete_note when token only carries tools:read (403 MONACA_INSUFFICIENT_SCOPE)",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const prm = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo", { useJar: false });
      if (prm.status === 404) {
        ctx.skip("Origin does not mount /mcp/demo");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f09-scp",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200);
        const token = asStr(asObj(tokRes.json).access_token);

        const denied = await ctx.http.postJson(
          "/mcp/demo",
          {
            jsonrpc: "2.0",
            id: "del-1",
            method: "tools/call",
            params: { name: "delete_note", arguments: { id: "note_welcome" } },
          },
          {
            useJar: false,
            headers: {
              accept: "application/json, text/event-stream",
              authorization: `Bearer ${token}`,
            },
          },
        );
        if (denied.status === 404) {
          ctx.skip("Origin does not mount /mcp/demo");
        }
        ctx.assert.problem(denied, 403, "MONACA_INSUFFICIENT_SCOPE");
        ctx.assert.bearerChallenge(denied, 403, "insufficient_scope", "tools:write");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F09-05",
    name: "MCP resource guard rejects unknown tool with 403 MONACA_TOOL_UNKNOWN and audits tool.denied",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const prm = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo", { useJar: false });
      if (prm.status === 404) {
        ctx.skip("Origin does not mount /mcp/demo");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "t2-f09-unk",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: setup.keyPair.privateKey,
          kid: setup.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: setup.agentId,
            scope: "tools:read",
            resource,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200);
        const token = asStr(asObj(tokRes.json).access_token);

        const unknown = await ctx.http.postJson(
          "/mcp/demo",
          {
            jsonrpc: "2.0",
            id: "unk-1",
            method: "tools/call",
            params: { name: "drop_all_tables", arguments: {} },
          },
          {
            useJar: false,
            headers: {
              accept: "application/json, text/event-stream",
              authorization: `Bearer ${token}`,
            },
          },
        );
        if (unknown.status === 404) {
          ctx.skip("Origin does not mount /mcp/demo");
        }
        ctx.assert.problem(unknown, 403, "MONACA_TOOL_UNKNOWN");

        const aud = await ctx.http.get(
          `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(setup.grantId)}&action=tool.denied`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(aud.status, 200);
        const items = asObj(aud.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(items.some((e) => e.action === "tool.denied" && e.decision === "deny"));
      } finally {
        await setup.cleanup();
      }
    },
  },

  // =========================================================================
  // F10: SAML 2.0 SP Federation & OIDC SSO / Generic Social
  // =========================================================================
  {
    id: "T2-F10-01",
    name: "SAML connector creation rejects WantAuthnRequestsSigned, missing cert/Redirect SSO, DTD, and domain conflict",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const connId = ctx.fixtures.prefix("t2-saml1").slice(0, 28);
      const oidcId = ctx.fixtures.prefix("t2-oidc1").slice(0, 28);
      const domain = `${connId}.e2e.test`;
      const validMeta = buildSamlIdpMetadata({
        entityId: `https://idp-${connId}.e2e.test/metadata`,
        ssoUrl: `https://idp-${connId}.e2e.test/sso`,
      });
      ctx.fixtures.registerCleanup(`delete t2-f10-01 connectors`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(oidcId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
      });

      try {
        const signedReq = validMeta.replace("<IDPSSODescriptor ", '<IDPSSODescriptor WantAuthnRequestsSigned="true" ');
        ctx.assert.problem(
          await ctx.http.postJson(
            "/v1/saml-connectors",
            { connector_id: connId, display_name: "Bad", metadata_xml: signedReq, email_domains: [domain] },
            { useJar: false, headers: h },
          ),
          400,
          "MONACA_INVALID_REQUEST",
        );

        const noKey = validMeta.replace(/<KeyDescriptor[\s\S]*?<\/KeyDescriptor>/, "");
        ctx.assert.problem(
          await ctx.http.postJson(
            "/v1/saml-connectors",
            { connector_id: connId, display_name: "Bad", metadata_xml: noKey, email_domains: [domain] },
            { useJar: false, headers: h },
          ),
          400,
          "MONACA_INVALID_REQUEST",
        );

        const noRedir = validMeta.replace(/<SingleSignOnService[^>]*\/>/, "");
        ctx.assert.problem(
          await ctx.http.postJson(
            "/v1/saml-connectors",
            { connector_id: connId, display_name: "Bad", metadata_xml: noRedir, email_domains: [domain] },
            { useJar: false, headers: h },
          ),
          400,
          "MONACA_INVALID_REQUEST",
        );

        ctx.assert.problem(
          await ctx.http.postJson(
            "/v1/saml-connectors",
            {
              connector_id: connId,
              display_name: "Bad",
              metadata_xml: `<!DOCTYPE EntityDescriptor [<!ENTITY xxe "x">]>${validMeta}`,
              email_domains: [domain],
            },
            { useJar: false, headers: h },
          ),
          400,
          "MONACA_INVALID_REQUEST",
        );

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              "/v1/saml-connectors",
              { connector_id: connId, display_name: "Okta", metadata_xml: validMeta, email_domains: [domain] },
              { useJar: false, headers: h },
            )
          ).status,
          201,
        );

        const domConflict = await ctx.http.postJson(
          "/v1/sso-connectors",
          {
            connector_id: oidcId,
            display_name: "Conflict",
            issuer: `https://idp-${connId}.e2e.test`,
            authorize_url: `https://idp-${connId}.e2e.test/auth`,
            token_url: `https://idp-${connId}.e2e.test/token`,
            userinfo_url: `https://idp-${connId}.e2e.test/ui`,
            client_id: "c",
            client_secret: "s",
            email_domains: [domain],
          },
          { useJar: false, headers: h },
        );
        ctx.assert.problem(domConflict, 409, "MONACA_SSO_DOMAIN_TAKEN");
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: h });
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(oidcId)}`, { useJar: false, headers: h });
      }
    },
  },
  {
    id: "T2-F10-02",
    name: "SAML ACS rejects missing RelayState, IdP-initiated, DTD, unsigned, multi-assertion, and RelayState replay",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const client = await createTempClient(ctx, adminToken, { label: "t2-f10-acs" });
      const connId = ctx.fixtures.prefix("t2-saml2").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const domain = `${connId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete saml2 ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
      });

      try {
        ctx.assert.equal(
          (
            await ctx.http.postJson(
              "/v1/saml-connectors",
              {
                connector_id: connId,
                display_name: "ACS Checks",
                metadata_xml: buildSamlIdpMetadata({ entityId: idpEntity, ssoUrl: `https://idp-${connId}.e2e.test/sso` }),
                email_domains: [domain],
              },
              { useJar: false, headers: h },
            )
          ).status,
          201,
        );
        const { interactionId } = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        const ssoAuth = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(interactionId)}`);
        const relay = new URL(ssoAuth.location!).searchParams.get("RelayState")!;

        const respXml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_u"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${idpEntity}</saml:Issuer><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" IssueInstant="2026-11-06T00:00:00Z" Version="2.0"><saml:Issuer>${idpEntity}</saml:Issuer></saml:Assertion></samlp:Response>`;

        const noRelay = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(respXml),
        });
        ctx.assert.problem(noRelay, 400, "MONACA_INVALID_REQUEST");

        const idpInit = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(
            `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"/></samlp:Response>`,
          ),
          RelayState: relay,
        });
        ctx.assert.problem(idpInit, 400, "MONACA_INVALID_REQUEST");

        const badB64 = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: "%%%",
          RelayState: relay,
        });
        ctx.assert.problem(badB64, 400, "MONACA_INVALID_REQUEST");

        const dtd = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(`<!DOCTYPE Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>${respXml}`),
          RelayState: relay,
        });
        ctx.assert.problem(dtd, 400, "MONACA_INVALID_REQUEST");

        const twoAssert = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(
            `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="_u"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1"/><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a2"/></samlp:Response>`,
          ),
          RelayState: relay,
        });
        ctx.assert.problem(twoAssert, 400, "MONACA_INVALID_REQUEST");

        const unsigned = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(respXml),
          RelayState: relay,
        });
        ctx.assert.problem(unsigned, 400, "MONACA_INVALID_REQUEST");

        // Replay of RelayState after failed attempt -> 400
        const replay = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(respXml),
          RelayState: relay,
        });
        ctx.assert.problem(replay, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: h });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F10-03",
    name: "Signed SAML assertion rejects unverified email (403 MONACA_SSO_EMAIL_UNVERIFIED) and outside domain (403 MONACA_SSO_DOMAIN_MISMATCH)",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const client = await createTempClient(ctx, adminToken, { label: "t2-f10-dom" });
      const connId = ctx.fixtures.prefix("t2-saml3").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const domain = `${connId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete saml3 ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
      });

      try {
        const cRes = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "Domain Guard",
            metadata_xml: buildSamlIdpMetadata({ entityId: idpEntity, ssoUrl: `https://idp-${connId}.e2e.test/sso` }),
            email_domains: [domain],
          },
          { useJar: false, headers: h },
        );
        ctx.assert.equal(cRes.status, 201);
        const cBody = asObj(cRes.json);
        const acsUrl = asStr(cBody.acs_url);
        const spEntityId = asStr(cBody.sp_metadata_url);

        // 1. email_verified=false -> 403 MONACA_SSO_EMAIL_UNVERIFIED
        const flow1 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        const sso1 = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(flow1.interactionId)}`);
        const u1 = new URL(sso1.location!);
        const reqId1 = /\bID="([^"]+)"/.exec(inflateSamlRedirect(u1.searchParams.get("SAMLRequest")!))![1]!;
        const unverifiedResp = buildSignedSamlResponse({
          issuer: idpEntity,
          inResponseTo: reqId1,
          recipient: acsUrl,
          audience: spEntityId,
          nameId: `bob@${domain}`,
          email: `bob@${domain}`,
          emailVerified: false,
        });
        const r1 = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(unverifiedResp),
          RelayState: u1.searchParams.get("RelayState")!,
        });
        ctx.assert.problem(r1, 403, "MONACA_SSO_EMAIL_UNVERIFIED");

        // 2. email domain outside email_domains -> 403 MONACA_SSO_DOMAIN_MISMATCH
        const flow2 = await startAuth(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, organization: ctx.org });
        const sso2 = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(flow2.interactionId)}`);
        const u2 = new URL(sso2.location!);
        const reqId2 = /\bID="([^"]+)"/.exec(inflateSamlRedirect(u2.searchParams.get("SAMLRequest")!))![1]!;
        const wrongDomResp = buildSignedSamlResponse({
          issuer: idpEntity,
          inResponseTo: reqId2,
          recipient: acsUrl,
          audience: spEntityId,
          nameId: "eve@outside.example.invalid",
          email: "eve@outside.example.invalid",
          emailVerified: true,
        });
        const r2 = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(wrongDomResp),
          RelayState: u2.searchParams.get("RelayState")!,
        });
        ctx.assert.problem(r2, 403, "MONACA_SSO_DOMAIN_MISMATCH");
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: h });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F10-04",
    name: "SAML SLO rejects unsigned Redirect/POST requests, DTDs, and stale IssueInstant (>120s skew)",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const connId = ctx.fixtures.prefix("t2-saml4").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const domain = `${connId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete saml4 ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
      });

      try {
        const cRes = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "SLO Guard",
            metadata_xml: buildSamlIdpMetadata({
              entityId: idpEntity,
              ssoUrl: `https://idp-${connId}.e2e.test/sso`,
              sloUrl: `https://idp-${connId}.e2e.test/slo`,
            }),
            email_domains: [domain],
          },
          { useJar: false, headers: h },
        );
        ctx.assert.equal(cRes.status, 201);
        const sloUrl = asStr(asObj(cRes.json).slo_url);
        const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
        const unsignedXml = `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_uns" Version="2.0" IssueInstant="${nowIso}" Destination="${sloUrl}"><saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${idpEntity}</saml:Issuer><saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">u@${domain}</saml:NameID></samlp:LogoutRequest>`;

        const unsRedir = await ctx.http.get(
          `/t/${ctx.tenant}/sso/${connId}/slo?SAMLRequest=${encodeURIComponent(deflateSamlRedirect(unsignedXml))}`,
        );
        ctx.assert.problem(unsRedir, 400, "MONACA_INVALID_REQUEST");

        const unsPost = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/slo`, {
          SAMLRequest: encodeSamlPost(unsignedXml),
        });
        ctx.assert.problem(unsPost, 400, "MONACA_INVALID_REQUEST");

        const dtdPost = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/slo`, {
          SAMLRequest: encodeSamlPost(`<!DOCTYPE LogoutRequest [<!ENTITY e "x">]>${unsignedXml}`),
        });
        ctx.assert.problem(dtdPost, 400, "MONACA_INVALID_REQUEST");

        const staleQuery = buildSignedLogoutRequestRedirectQuery({
          issuer: idpEntity,
          destination: sloUrl,
          nameId: `u@${domain}`,
          now: new Date(Date.now() - 600_000),
        });
        const staleRes = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/slo?${staleQuery}`);
        ctx.assert.problem(staleRes, 400, "MONACA_INVALID_REQUEST");

        // Also verify replay of a valid signed LogoutRequest is rejected
        const validPost = buildSignedLogoutRequestPost({
          id: `_slorep_${crypto.randomUUID().slice(0, 8)}`,
          issuer: idpEntity,
          destination: sloUrl,
          nameId: `u@${domain}`,
        });
        const okPost = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/slo`, {
          SAMLRequest: encodeSamlPost(validPost),
        });
        ctx.assert.equal(okPost.status, 200);
        const replayPost = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/slo`, {
          SAMLRequest: encodeSamlPost(validPost),
        });
        ctx.assert.problem(replayPost, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: h });
      }
    },
  },
  {
    id: "T2-F10-05",
    name: "OIDC SSO & Social connectors reject duplicates (409), missing state cookie (400), and unknown deletes (404)",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const h = { authorization: `Bearer ${adminToken}` };
      const ssoId = ctx.fixtures.prefix("t2-sso").slice(0, 28);
      const socId = ctx.fixtures.prefix("t2-soc").slice(0, 28);
      const domain = `${ssoId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete t2-f10-05 connectors`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(ssoId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(socId)}`, { useJar: false, headers: { authorization: `Bearer ${tok}` } });
      });

      try {
        ctx.assert.equal(
          (
            await ctx.http.postJson(
              "/v1/sso-connectors",
              {
                connector_id: ssoId,
                display_name: "OIDC",
                issuer: "https://idp.e2e.invalid",
                authorize_url: "https://idp.e2e.invalid/authorize",
                token_url: "https://idp.e2e.invalid/token",
                userinfo_url: "https://idp.e2e.invalid/userinfo",
                client_id: "c1",
                client_secret: "s1",
                email_domains: [domain],
              },
              { useJar: false, headers: h },
            )
          ).status,
          201,
        );
        const dupSso = await ctx.http.postJson(
          "/v1/sso-connectors",
          {
            connector_id: ssoId,
            display_name: "OIDC Dup",
            issuer: "https://idp2.e2e.invalid",
            authorize_url: "https://idp2.e2e.invalid/authorize",
            token_url: "https://idp2.e2e.invalid/token",
            userinfo_url: "https://idp2.e2e.invalid/userinfo",
            client_id: "c2",
            client_secret: "s2",
            email_domains: [`other-${domain}`],
          },
          { useJar: false, headers: h },
        );
        ctx.assert.problem(dupSso, 409, "MONACA_SSO_CONNECTOR_EXISTS");

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              "/v1/connectors",
              {
                connector_id: socId,
                provider: "generic",
                display_name: "Social",
                authorize_url: "https://soc.e2e.invalid/authorize",
                token_url: "https://soc.e2e.invalid/token",
                userinfo_url: "https://soc.e2e.invalid/userinfo",
                client_id: "c1",
                client_secret: "s1",
              },
              { useJar: false, headers: h },
            )
          ).status,
          201,
        );
        const dupSoc = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: socId,
            provider: "generic",
            display_name: "Social Dup",
            authorize_url: "https://soc.e2e.invalid/authorize",
            token_url: "https://soc.e2e.invalid/token",
            userinfo_url: "https://soc.e2e.invalid/userinfo",
            client_id: "c1",
            client_secret: "s1",
          },
          { useJar: false, headers: h },
        );
        ctx.assert.problem(dupSoc, 409, "MONACA_CONNECTOR_EXISTS");

        const noCookieCb = await ctx.http.get(`/t/${ctx.tenant}/connectors/${socId}/callback?code=x&state=y`, {
          useJar: false,
        });
        ctx.assert.problem(noCookieCb, 400, "MONACA_INVALID_REQUEST");

        const delMissing = await ctx.http.delete(`/v1/connectors/${ctx.fixtures.prefix("missing-soc")}`, {
          useJar: false,
          headers: h,
        });
        ctx.assert.problem(delMissing, 404, "MONACA_NOT_FOUND");
      } finally {
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(ssoId)}`, { useJar: false, headers: h });
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(socId)}`, { useJar: false, headers: h });
      }
    },
  },
];
