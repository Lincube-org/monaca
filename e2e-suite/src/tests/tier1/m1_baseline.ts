import { createLocalJWKSet, jwtVerify } from "jose";
import {
  buildDpopProof,
  buildSamlIdpMetadata,
  buildSignedLogoutRequestPost,
  buildSignedLogoutRequestRedirectQuery,
  buildSignedSamlResponse,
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
  displayName: string;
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

function asArr(val: unknown, label = "JSON array"): unknown[] {
  if (!Array.isArray(val)) throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  return val;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const parts = jwt.split(".");
  const payloadB64 = parts[1];
  if (!payloadB64) {
    throw new Error("Malformed JWT: missing payload segment");
  }
  return asObj(JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")), "JWT payload");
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
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    isThirdParty?: boolean;
  },
): Promise<CreatedClient> {
  const clientId = makeClientId(ctx, opts.label);
  ctx.fixtures.assertNotProtected(clientId);
  const redirectUri = opts.redirectUris?.[0] ?? `http://127.0.0.1:59999/cb/${clientId}`;
  const postLogoutRedirectUri = opts.postLogoutRedirectUris?.[0] ?? `http://127.0.0.1:59999/logout/${clientId}`;
  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${opts.label}`,
      kind: opts.kind ?? "confidential",
      redirect_uris: opts.redirectUris ?? [redirectUri],
      post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [postLogoutRedirectUri],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
      is_third_party: opts.isThirdParty ?? false,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/clients (${clientId}) failed: ${res.text}`);
  const body = asObj(res.json, "created client");
  const id = asStr(body.id, "client row id");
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
  opts: { label: string; email?: string; password?: string; displayName?: string },
): Promise<CreatedAccount> {
  const email = opts.email ?? ctx.fixtures.email(opts.label);
  ctx.fixtures.assertNotProtected(email);
  const password = opts.password ?? `Pw!${crypto.randomUUID().slice(0, 12)}Aa9`;
  const displayName = opts.displayName ?? `User ${opts.label}`;
  const res = await ctx.http.postJson(
    "/v1/accounts",
    { email, display_name: displayName, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/accounts (${email}) failed: ${res.text}`);
  const body = asObj(res.json, "created account");
  const id = asStr(body.id, "account id");
  ctx.fixtures.registerCleanup(`delete account ${email}`, async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/accounts/${encodeURIComponent(id)}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  });
  return { id, email, password, displayName };
}

async function deleteTempAccount(ctx: TestContext, adminToken: string, account: { id: string; email: string }): Promise<void> {
  await ctx.http.delete(
    `/v1/accounts/${encodeURIComponent(account.id)}?confirm=${encodeURIComponent(account.email)}`,
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
}

function extractInteractionId(res: HttpResponse, baseUrl: string): string {
  const loc = res.location;
  if (!loc) {
    throw new Error(`Expected Location header on ${res.status}, got none (${res.text})`);
  }
  const iid = new URL(loc, baseUrl).searchParams.get("interaction");
  if (!iid) {
    throw new Error(`Location "${loc}" missing interaction query parameter`);
  }
  return iid;
}

async function followUntilRedirectUri(
  ctx: TestContext,
  startUrl: string,
  redirectUri: string,
  maxHops = 8,
): Promise<HttpResponse> {
  let current = startUrl;
  for (let i = 0; i < maxHops; i++) {
    const res = await ctx.http.get(current, { redirect: "manual" });
    if (res.status >= 300 && res.status < 400 && res.location) {
      if (res.location.startsWith(redirectUri)) {
        return res;
      }
      current = new URL(res.location, ctx.http.resolveUrl(current)).toString();
      continue;
    }
    throw new Error(`Expected 3xx redirect toward ${redirectUri}, got ${res.status} at ${current}: ${res.text}`);
  }
  throw new Error(`Exceeded ${maxHops} redirects waiting for ${redirectUri}`);
}

function extractCodeFromRedirect(redirectTo: string): string {
  const code = new URL(redirectTo).searchParams.get("code");
  if (!code) {
    throw new Error(`redirect_to "${redirectTo}" missing code parameter`);
  }
  return code;
}

async function startAuthorizeInteraction(
  ctx: TestContext,
  opts: {
    clientId: string;
    redirectUri: string;
    scope?: string;
    state?: string;
    nonce?: string;
    organization?: string;
    resource?: string;
    dpopJkt?: string;
    prompt?: string;
  },
): Promise<{ interactionId: string; verifier: string; state: string; nonce: string }> {
  const pkce = generatePkce();
  const state = opts.state ?? `st-${crypto.randomUUID().slice(0, 8)}`;
  const nonce = opts.nonce ?? `n-${crypto.randomUUID().slice(0, 8)}`;
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: "S256",
    ...(opts.organization ? { organization: opts.organization } : {}),
    ...(opts.resource ? { resource: opts.resource } : {}),
    ...(opts.dpopJkt ? { dpop_jkt: opts.dpopJkt } : {}),
    ...(opts.prompt ? { prompt: opts.prompt } : {}),
  });
  const authRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${params}`);
  ctx.assert.equal(authRes.status, 302, `Expected 302 from /authorize, got ${authRes.status}: ${authRes.text}`);
  const interactionId = extractInteractionId(authRes, ctx.baseUrl);
  return { interactionId, verifier: pkce.verifier, state, nonce };
}

async function exchangeAuthCode(
  ctx: TestContext,
  opts: {
    code: string;
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    verifier: string;
    dpopKey?: Es256KeyMaterial;
  },
): Promise<Record<string, unknown>> {
  const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = encodeBasic(opts.clientId, opts.clientSecret);
  }
  if (opts.dpopKey) {
    headers.dpop = await buildDpopProof({
      method: "POST",
      url: tokenUrl,
      privateKey: opts.dpopKey.privateKey,
      publicJwk: opts.dpopKey.publicJwk,
    });
  }
  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code: opts.code,
    redirect_uri: opts.redirectUri,
    code_verifier: opts.verifier,
    ...(opts.clientSecret ? {} : { client_id: opts.clientId }),
  };
  const res = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, {
    useJar: false,
    headers,
  });
  ctx.assert.equal(res.status, 200, `Token exchange failed (${res.status}): ${res.text}`);
  return asObj(res.json, "token response");
}

async function signInAndExchange(
  ctx: TestContext,
  opts: {
    client: CreatedClient;
    email: string;
    password: string;
    scope?: string;
    organization?: string;
    resource?: string;
    dpopKey?: Es256KeyMaterial;
    bindDpopJkt?: boolean;
  },
): Promise<{
  tokenBody: Record<string, unknown>;
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  nonce: string;
}> {
  const { interactionId, verifier, nonce } = await startAuthorizeInteraction(ctx, {
    clientId: opts.client.clientId,
    redirectUri: opts.client.redirectUri,
    scope: opts.scope,
    organization: opts.organization ?? ctx.org,
    resource: opts.resource,
    dpopJkt: opts.bindDpopJkt && opts.dpopKey ? opts.dpopKey.jkt : undefined,
  });
  const signInRes = await ctx.http.postJson(
    `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-in`,
    { email: opts.email, password: opts.password },
  );
  ctx.assert.equal(signInRes.status, 200, `Interaction sign-in failed: ${signInRes.text}`);
  const signInBody = asObj(signInRes.json, "sign-in response");
  const redirectTo = asStr(signInBody.redirect_to, "redirect_to");
  const code = extractCodeFromRedirect(redirectTo);
  const tokenBody = await exchangeAuthCode(ctx, {
    code,
    clientId: opts.client.clientId,
    clientSecret: opts.client.secret,
    redirectUri: opts.client.redirectUri,
    verifier,
    dpopKey: opts.dpopKey,
  });
  const accessToken = asStr(tokenBody.access_token, "access_token");
  const idToken = asStr(tokenBody.id_token, "id_token");
  const refreshToken = typeof tokenBody.refresh_token === "string" ? tokenBody.refresh_token : undefined;
  return { tokenBody, accessToken, idToken, refreshToken, nonce };
}

async function fetchMailPayload(
  ctx: TestContext,
  to: string,
  purpose: string,
): Promise<Record<string, unknown>> {
  const query = new URLSearchParams({ tenant: ctx.tenant, to, purpose });
  const res = await ctx.http.get(`/internal/mail?${query}`, {
    useJar: false,
    headers: { "x-monaca-internal-secret": ctx.internalSecret },
  });
  ctx.assert.equal(res.status, 200, `GET /internal/mail (${purpose}) failed: ${res.text}`);
  const body = asObj(res.json, "dev mail response");
  return asObj(body.payload, "dev mail payload");
}

async function createAgentSetup(
  ctx: TestContext,
  adminToken: string,
  opts: { label: string; scopes: string[]; resource: string; expiresAt?: string },
): Promise<{
  account: CreatedAccount;
  agentId: string;
  keyId: string;
  kid: string;
  keyPair: Es256KeyMaterial;
  grantId: string;
  cleanup: () => Promise<void>;
}> {
  const account = await createTempAccount(ctx, adminToken, { label: `${opts.label}-owner` });
  const memRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: account.id, role: "member" },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(memRes.status, 201, `Add member failed: ${memRes.text}`);

  const agentRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents`,
    { name: ctx.fixtures.prefix(`${opts.label}-agent`), description: "E2E agent", owner_account_id: account.id },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agentRes.status, 201, `Create agent failed: ${agentRes.text}`);
  const agentBody = asObj(agentRes.json, "agent");
  const agentId = asStr(agentBody.id, "agent id");

  const keyPair = await generateEs256KeyPair(`kid-${opts.label}`);
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(agentId)}/keys`,
    { public_jwk: keyPair.publicJwk, alg: "ES256", kid: keyPair.kid },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201, `Register agent key failed: ${keyRes.text}`);
  const keyId = asStr(asObj(keyRes.json, "agent key").id, "key id");

  const grantRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/grants`,
    {
      agent_id: agentId,
      account_id: account.id,
      scopes: opts.scopes,
      resource: opts.resource,
      ...(opts.expiresAt ? { expires_at: opts.expiresAt } : {}),
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(grantRes.status, 201, `Create grant failed: ${grantRes.text}`);
  const grantId = asStr(asObj(grantRes.json, "grant").id, "grant id");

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
  ctx.fixtures.registerCleanup(`agent setup ${opts.label}`, cleanup);

  return { account, agentId, keyId, kid: keyPair.kid, keyPair, grantId, cleanup };
}

export const tests: TestCase[] = [
  // =========================================================================
  // F01: Health, Version, Metrics, OIDC/RFC8414 Discovery & JWKS
  // =========================================================================
  {
    id: "T1-F01-01",
    name: "Health and version endpoints report ok and monaca-server version",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const health = await ctx.http.get("/healthz", { useJar: false });
      ctx.assert.equal(health.status, 200);
      const hBody = asObj(health.json, "/healthz");
      ctx.assert.equal(hBody.status, "ok");

      const ver = await ctx.http.get("/version", { useJar: false });
      ctx.assert.equal(ver.status, 200);
      const vBody = asObj(ver.json, "/version");
      ctx.assert.equal(vBody.name, "monaca-server");
      ctx.assert.match(asStr(vBody.version, "version"), /^\d+\.\d+\.\d+/);
    },
  },
  {
    id: "T1-F01-02",
    name: "Prometheus metrics endpoint exports HTTP request counters",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      await ctx.http.get("/healthz", { useJar: false });
      const res = await ctx.http.get("/metrics", {
        useJar: false,
        headers: { accept: "text/plain" },
      });
      ctx.assert.equal(res.status, 200);
      const ct = (res.headers.get("content-type") ?? "").toLowerCase();
      ctx.assert.includes(ct, "text/plain");
      ctx.assert.includes(res.text, "monaca_http_requests_total");
    },
  },
  {
    id: "T1-F01-03",
    name: "OIDC discovery document exposes complete tenant endpoints and capabilities",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(res.status, 200);
      const doc = asObj(res.json, "OIDC discovery");
      const issuer = asStr(doc.issuer, "issuer");
      ctx.assert.ok(issuer.endsWith(`/t/${ctx.tenant}`), `Unexpected issuer: ${issuer}`);
      ctx.assert.equal(doc.authorization_endpoint, `${issuer}/oauth2/authorize`);
      ctx.assert.equal(doc.token_endpoint, `${issuer}/oauth2/token`);
      ctx.assert.equal(doc.userinfo_endpoint, `${issuer}/oauth2/userinfo`);
      ctx.assert.equal(doc.introspection_endpoint, `${issuer}/oauth2/introspect`);
      ctx.assert.equal(doc.revocation_endpoint, `${issuer}/oauth2/revoke`);
      ctx.assert.equal(doc.pushed_authorization_request_endpoint, `${issuer}/oauth2/par`);
      ctx.assert.equal(doc.end_session_endpoint, `${issuer}/oauth2/end-session`);
      ctx.assert.equal(doc.jwks_uri, `${issuer}/.well-known/jwks.json`);
      ctx.assert.includesItem(doc.code_challenge_methods_supported as string[], "S256");
      ctx.assert.includesItem(doc.dpop_signing_alg_values_supported as string[], "ES256");
      ctx.assert.includesItem(doc.authorization_details_types_supported as string[], "monaca_grant");
    },
  },
  {
    id: "T1-F01-04",
    name: "RFC 8414 authorization server metadata matches OIDC discovery byte-for-byte",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const oidc = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      const rfc8414 = await ctx.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false });
      ctx.assert.equal(oidc.status, 200);
      ctx.assert.equal(rfc8414.status, 200);
      ctx.assert.equal(rfc8414.text, oidc.text, "RFC 8414 and OIDC discovery must have byte-identical JSON");
    },
  },
  {
    id: "T1-F01-05",
    name: "Tenant JWKS publishes public ES256 key(s) that verify minted id_token signatures",
    featureId: "F01",
    reqId: "R2-HK / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);
      const jwks = asObj(jwksRes.json, "JWKS") as { keys: Array<Record<string, unknown>> };
      ctx.assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1, "JWKS keys must be non-empty");
      for (const k of jwks.keys) {
        ctx.assert.equal(k.kty, "EC");
        ctx.assert.equal(k.crv, "P-256");
        ctx.assert.equal(k.alg, "ES256");
        ctx.assert.equal(k.d, undefined, "JWKS must never expose private parameter d");
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f01-jwks" });
      const account = await createTempAccount(ctx, adminToken, { label: "f01-jwks" });
      try {
        const { idToken, nonce } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
        });
        const jwkSet = createLocalJWKSet(jwks as Parameters<typeof createLocalJWKSet>[0]);
        const disc = asObj((await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`)).json);
        const verified = await jwtVerify(idToken, jwkSet, {
          issuer: asStr(disc.issuer),
          audience: client.clientId,
        });
        ctx.assert.equal(verified.payload.sub, account.id);
        ctx.assert.equal(verified.payload.nonce, nonce);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F02: OAuth 2.1 Auth Code + PKCE + PAR + UserInfo + Introspect + Revoke + End-Session
  // =========================================================================
  {
    id: "T1-F02-01",
    name: "Confidential Auth Code + PKCE S256 issues array-scoped access_token, id_token with at_hash, and refresh_token",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f02-code",
        scopes: ["openid", "profile", "email", "offline_access"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "f02-code" });
      try {
        const { tokenBody, accessToken, idToken, refreshToken, nonce } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile email offline_access",
        });
        ctx.assert.equal(tokenBody.token_type, "Bearer");
        ctx.assert.ok(Array.isArray(tokenBody.scope), "token response scope must be an array");
        ctx.assert.includesItem(tokenBody.scope as string[], "openid");
        ctx.assert.includesItem(tokenBody.scope as string[], "offline_access");
        ctx.assert.ok(typeof refreshToken === "string" && refreshToken.length > 0, "expected refresh_token");

        const atClaims = decodeJwtPayload(accessToken);
        ctx.assert.equal(atClaims.sub, account.id);
        ctx.assert.ok(Array.isArray(atClaims.scope));

        const idClaims = decodeJwtPayload(idToken);
        ctx.assert.equal(idClaims.nonce, nonce);
        ctx.assert.equal(idClaims.email, account.email);
        ctx.assert.equal(asStr(idClaims.at_hash, "at_hash").length, 22);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F02-02",
    name: "PAR returns 201 no-store request_uri and completes public-client PKCE S256 flow",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f02-par",
        kind: "public",
        scopes: ["openid", "profile", "email"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "f02-par" });
      try {
        const pkce = generatePkce();
        const state = `par-${crypto.randomUUID().slice(0, 8)}`;
        const nonce = `parn-${crypto.randomUUID().slice(0, 8)}`;
        const parRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile email",
            state,
            nonce,
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            organization: ctx.org,
          },
          { useJar: false },
        );
        ctx.assert.equal(parRes.status, 201, `PAR failed: ${parRes.text}`);
        ctx.assert.includes((parRes.headers.get("cache-control") ?? "").toLowerCase(), "no-store");
        const parBody = asObj(parRes.json, "PAR response");
        const requestUri = asStr(parBody.request_uri, "request_uri");
        ctx.assert.ok(requestUri.startsWith("urn:ietf:params:oauth:request_uri:"));
        ctx.assert.equal(typeof parBody.expires_in, "number");

        const authRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            client_id: client.clientId,
            request_uri: requestUri,
          })}`,
        );
        ctx.assert.equal(authRes.status, 302);
        const iid = extractInteractionId(authRes, ctx.baseUrl);
        const signInRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(signInRes.status, 200);
        const code = extractCodeFromRedirect(asStr(asObj(signInRes.json).redirect_to));
        const tokenBody = await exchangeAuthCode(ctx, {
          code,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          verifier: pkce.verifier,
        });
        const idClaims = decodeJwtPayload(asStr(tokenBody.id_token));
        ctx.assert.equal(idClaims.sub, account.id);
        ctx.assert.equal(idClaims.nonce, nonce);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F02-03",
    name: "UserInfo returns profile and email claims scoped by granted scopes",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f02-ui" });
      const account = await createTempAccount(ctx, adminToken, { label: "f02-ui", displayName: "UserInfo Probe" });
      try {
        const { accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile email",
        });
        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200, `UserInfo failed: ${uiRes.text}`);
        const ui = asObj(uiRes.json, "userinfo");
        ctx.assert.equal(ui.sub, account.id);
        ctx.assert.equal(ui.name, "UserInfo Probe");
        ctx.assert.equal(ui.email, account.email);
        ctx.assert.equal(ui.email_verified, true);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F02-04",
    name: "Introspect reports space-delimited scope string and refresh token rotation issues new token pair",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f02-intro" });
      const account = await createTempAccount(ctx, adminToken, { label: "f02-intro" });
      try {
        const { accessToken, refreshToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile offline_access",
        });
        const basic = encodeBasic(client.clientId, client.secret!);
        const introAccess = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/introspect`,
          { token: accessToken, token_type_hint: "access_token" },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(introAccess.status, 200);
        const iaBody = asObj(introAccess.json, "introspect access");
        ctx.assert.equal(iaBody.active, true);
        ctx.assert.equal(iaBody.token_type, "Bearer");
        ctx.assert.equal(typeof iaBody.scope, "string", "introspect scope must be a space-delimited string");
        ctx.assert.includes(iaBody.scope as string, "openid");

        const introRefresh = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/introspect`,
          { token: refreshToken!, token_type_hint: "refresh_token" },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(introRefresh.status, 200);
        const irBody = asObj(introRefresh.json, "introspect refresh");
        ctx.assert.equal(irBody.active, true);
        ctx.assert.equal(irBody.token_type, "refresh_token");

        const rotated = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(rotated.status, 200, `Refresh rotation failed: ${rotated.text}`);
        const rBody = asObj(rotated.json, "rotated token");
        ctx.assert.notEqual(rBody.refresh_token, refreshToken);
        ctx.assert.ok(typeof rBody.access_token === "string");
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F02-05",
    name: "Revoke invalidates access/refresh tokens and end-session logs out SSO cookie with state redirect",
    featureId: "F02",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f02-end" });
      const account = await createTempAccount(ctx, adminToken, { label: "f02-end" });
      try {
        const { accessToken, idToken, refreshToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid profile offline_access",
        });
        const basic = encodeBasic(client.clientId, client.secret!);
        const revAccess = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/revoke`,
          { token: accessToken, token_type_hint: "access_token" },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(revAccess.status, 200);
        const introAfter = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/introspect`,
          { token: accessToken },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(asObj(introAfter.json).active, false);

        const revRefresh = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/revoke`,
          { token: refreshToken!, token_type_hint: "refresh_token" },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(revRefresh.status, 200);

        const pkce = generatePkce();
        const silentBefore = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid",
            state: "sil-1",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            prompt: "none",
          })}`,
        );
        ctx.assert.equal(silentBefore.status, 302);
        ctx.assert.ok(new URL(silentBefore.location!, ctx.baseUrl).searchParams.get("code"), "silent auth should succeed before logout");

        const logoutState = `out-${crypto.randomUUID().slice(0, 8)}`;
        const endRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?${new URLSearchParams({
            id_token_hint: idToken,
            post_logout_redirect_uri: client.postLogoutRedirectUri,
            state: logoutState,
          })}`,
        );
        ctx.assert.equal(endRes.status, 302);
        const endLoc = new URL(endRes.location!);
        ctx.assert.equal(endLoc.origin, new URL(client.postLogoutRedirectUri).origin);
        ctx.assert.equal(endLoc.searchParams.get("state"), logoutState);

        const silentAfter = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid",
            state: "sil-2",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            prompt: "none",
          })}`,
        );
        ctx.assert.equal(silentAfter.status, 302);
        ctx.assert.equal(new URL(silentAfter.location!, ctx.baseUrl).searchParams.get("error"), "login_required");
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
    id: "T1-F03-01",
    name: "DPoP proof on /token issues DPoP token_type and embeds cnf.jkt in access_token",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f03-bind" });
      const account = await createTempAccount(ctx, adminToken, { label: "f03-bind" });
      const dpopKey = await generateEs256KeyPair("dpop-1");
      try {
        const { tokenBody, accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
        });
        ctx.assert.equal(tokenBody.token_type, "DPoP");
        const claims = decodeJwtPayload(accessToken);
        const cnf = asObj(claims.cnf, "cnf");
        ctx.assert.equal(cnf.jkt, dpopKey.jkt);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F03-02",
    name: "DPoP-bound access_token accesses /userinfo with matching Authorization DPoP + proof ath",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f03-ui" });
      const account = await createTempAccount(ctx, adminToken, { label: "f03-ui" });
      const dpopKey = await generateEs256KeyPair("dpop-2");
      try {
        const { accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
        });
        const userinfoUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;
        const proof = await buildDpopProof({
          method: "GET",
          url: userinfoUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken,
        });
        const uiRes = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, accessToken, proof, {
          useJar: false,
        });
        ctx.assert.equal(uiRes.status, 200, `DPoP userinfo failed: ${uiRes.text}`);
        ctx.assert.equal(asObj(uiRes.json).sub, account.id);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F03-03",
    name: "dpop_jkt on /authorize binds authorization code and redeems cleanly with matching key",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f03-jkt" });
      const account = await createTempAccount(ctx, adminToken, { label: "f03-jkt" });
      const dpopKey = await generateEs256KeyPair("dpop-3");
      try {
        const { tokenBody, accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
          bindDpopJkt: true,
        });
        ctx.assert.equal(tokenBody.token_type, "DPoP");
        ctx.assert.equal(asObj(decodeJwtPayload(accessToken).cnf).jkt, dpopKey.jkt);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F03-04",
    name: "Refreshing a DPoP-bound refresh_token with matching proof preserves cnf.jkt binding",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f03-ref" });
      const account = await createTempAccount(ctx, adminToken, { label: "f03-ref" });
      const dpopKey = await generateEs256KeyPair("dpop-4");
      try {
        const { refreshToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid offline_access",
          dpopKey,
        });
        const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const refProof = await buildDpopProof({
          method: "POST",
          url: tokenUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
        });
        const refRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken! },
          {
            useJar: false,
            headers: {
              authorization: encodeBasic(client.clientId, client.secret!),
              dpop: refProof,
            },
          },
        );
        ctx.assert.equal(refRes.status, 200, `DPoP refresh failed: ${refRes.text}`);
        const body = asObj(refRes.json);
        ctx.assert.equal(body.token_type, "DPoP");
        const newAt = asStr(body.access_token);
        ctx.assert.equal(asObj(decodeJwtPayload(newAt).cnf).jkt, dpopKey.jkt);

        const uiProof = await buildDpopProof({
          method: "GET",
          url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken: newAt,
        });
        const uiRes = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, newAt, uiProof, {
          useJar: false,
        });
        ctx.assert.equal(uiRes.status, 200);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F03-05",
    name: "Introspecting a DPoP-bound token exposes token_type DPoP and cnf.jkt",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f03-intro" });
      const account = await createTempAccount(ctx, adminToken, { label: "f03-intro" });
      const dpopKey = await generateEs256KeyPair("dpop-5");
      try {
        const { accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          dpopKey,
        });
        const res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/introspect`,
          { token: accessToken },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.secret!) } },
        );
        ctx.assert.equal(res.status, 200);
        const body = asObj(res.json);
        ctx.assert.equal(body.active, true);
        ctx.assert.equal(body.token_type, "DPoP");
        ctx.assert.equal(asObj(body.cnf).jkt, dpopKey.jkt);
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
    id: "T1-F04-01",
    name: "Self-service email sign-up via /internal/mail verification creates account and mints tokens",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f04-signup" });
      const email = ctx.fixtures.email("f04-signup");
      const password = `Pw!${crypto.randomUUID().slice(0, 12)}Bb9`;
      let createdId: string | undefined;
      try {
        const { interactionId, verifier } = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const reqRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-up`, {
          email,
        });
        ctx.assert.equal(reqRes.status, 200, `sign-up request failed: ${reqRes.text}`);
        ctx.assert.equal(asObj(reqRes.json).verification_required, true);

        const mail = await fetchMailPayload(ctx, email, "sign_up");
        const code = asStr(mail.code, "sign_up mail code");

        const verRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-up/verify`,
          { email, code, password, display_name: "Self Signup" },
        );
        ctx.assert.equal(verRes.status, 200, `sign-up/verify failed: ${verRes.text}`);
        const authCode = extractCodeFromRedirect(asStr(asObj(verRes.json).redirect_to));
        const tok = await exchangeAuthCode(ctx, {
          code: authCode,
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier,
        });
        const idClaims = decodeJwtPayload(asStr(tok.id_token));
        ctx.assert.equal(idClaims.email, email);
        createdId = asStr(idClaims.sub);
      } finally {
        if (createdId) {
          await deleteTempAccount(ctx, adminToken, { id: createdId, email });
        }
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F04-06",
    name: "Self-service sign-up cannot join a non-default org without verified admission",
    featureId: "F04",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f04-org-signup" });
      const email = ctx.fixtures.email("f04-org-signup");
      const password = `Pw!${crypto.randomUUID().slice(0, 12)}Bb9`;
      const slug = ctx.fixtures.prefix("f04-org-signup").slice(0, 28).replace(/-+$/, "");
      let orgId: string | undefined;
      let invitationId: string | undefined;
      let accountId: string | undefined;

      try {
        const orgRes = await ctx.http.postJson(
          "/v1/orgs",
          { slug },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(orgRes.status, 201, `create org failed: ${orgRes.text}`);
        orgId = asStr(asObj(orgRes.json).id);

        const flow = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: slug,
        });
        const signup = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-up`,
          { email },
        );
        ctx.assert.equal(signup.status, 200, `sign-up request failed: ${signup.text}`);
        const mail = await fetchMailPayload(ctx, email, "sign_up");
        const code = asStr(mail.code, "sign-up code");
        const refused = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-up/verify`,
          { email, code, password },
        );
        ctx.assert.problem(refused, 403, "MONACA_INSUFFICIENT_SCOPE");

        const invite = await ctx.http.postJson(
          `/v1/orgs/${encodeURIComponent(slug)}/invitations`,
          { email, role: "member" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(invite.status, 201, `create invitation failed: ${invite.text}`);
        invitationId = asStr(asObj(invite.json).id);

        // The refused request did not consume the proof. The same verified email can continue
        // after the operator grants the exact admission the requested organization requires.
        const admitted = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-up/verify`,
          { email, code, password },
        );
        ctx.assert.equal(admitted.status, 200, `invited sign-up failed: ${admitted.text}`);
        const response = asObj(admitted.json);
        const redirectTo = asStr(response.redirect_to, "sign-up redirect");
        const token = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(redirectTo),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow.verifier,
        });
        const claims = decodeJwtPayload(asStr(token.id_token, "id_token"));
        accountId = asStr(claims.sub, "account sub");
        ctx.assert.equal(claims.email_verified, true, "email code must verify the sign-up address");

        const members = await ctx.http.get(`/v1/orgs/${encodeURIComponent(slug)}/members`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(members.status, 200, `list org members failed: ${members.text}`);
        const rows = asArr(asObj(members.json).items, "org members").map((item) => asObj(item));
        ctx.assert.ok(rows.some((row) => row.account_id === accountId && row.role === "member"));
      } finally {
        if (invitationId) {
          await ctx.http.delete(
            `/v1/orgs/${encodeURIComponent(slug)}/invitations/${encodeURIComponent(invitationId)}`,
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        if (accountId) await deleteTempAccount(ctx, adminToken, { id: accountId, email });
        if (orgId) {
          await ctx.http.patchJson(
            `/v1/orgs/${encodeURIComponent(orgId)}`,
            { state: "archived" },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F04-02",
    name: "Passwordless email code sign-in and magic link sign-in both mint tokens",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f04-less" });
      const account = await createTempAccount(ctx, adminToken, { label: "f04-less" });
      try {
        // 1. Email OTP code sign-in
        const flow1 = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const codeReq = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in/code`,
          { email: account.email },
        );
        ctx.assert.equal(codeReq.status, 200);
        ctx.assert.equal(asObj(codeReq.json).verification_required, true);
        const mail1 = await fetchMailPayload(ctx, account.email, "sign_in");
        const ver1 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in/code/verify`,
          { email: account.email, code: asStr(mail1.code) },
        );
        ctx.assert.equal(ver1.status, 200);
        const tok1 = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(asStr(asObj(ver1.json).redirect_to)),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow1.verifier,
        });
        ctx.assert.equal(decodeJwtPayload(asStr(tok1.id_token)).sub, account.id);

        // 2. Magic link sign-in
        const flow2 = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const linkReq = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in/link`,
          { email: account.email },
        );
        ctx.assert.equal(linkReq.status, 200);
        const mail2 = await fetchMailPayload(ctx, account.email, "sign_in_link");
        const verifyUrl = asStr(mail2.url, "magic link url");
        const linkVerify = await ctx.http.get(verifyUrl);
        ctx.assert.equal(linkVerify.status, 302);
        const tok2 = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(asStr(linkVerify.location)),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow2.verifier,
        });
        ctx.assert.equal(decodeJwtPayload(asStr(tok2.id_token)).sub, account.id);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F04-03",
    name: "Forgot-password reset via /internal/mail updates password and signs in",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f04-rst" });
      const account = await createTempAccount(ctx, adminToken, { label: "f04-rst" });
      const newPassword = `New!${crypto.randomUUID().slice(0, 12)}Cc9`;
      try {
        const flow = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const forgot = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/password/forgot`,
          { email: account.email },
        );
        ctx.assert.equal(forgot.status, 200);
        const mail = await fetchMailPayload(ctx, account.email, "password_reset");
        const resetRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/password/reset`,
          { email: account.email, code: asStr(mail.code), password: newPassword },
        );
        ctx.assert.equal(resetRes.status, 200);
        const tok = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(asStr(asObj(resetRes.json).redirect_to)),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow.verifier,
        });
        ctx.assert.equal(decodeJwtPayload(asStr(tok.id_token)).sub, account.id);

        const relogin = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: newPassword,
        });
        ctx.assert.equal(decodeJwtPayload(relogin.idToken).sub, account.id);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F04-04",
    name: "Account self-service updates profile/username, rotates password, and manages sessions",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f04-acct" });
      const account = await createTempAccount(ctx, adminToken, { label: "f04-acct" });
      const username = ctx.fixtures.username("f04acct");
      const nextPassword = `Rot!${crypto.randomUUID().slice(0, 12)}Dd9`;
      try {
        await signInAndExchange(ctx, { client, email: account.email, password: account.password });
        const patch = await ctx.http.patchJson(`/t/${ctx.tenant}/account`, {
          display_name: "Updated Centre",
          username,
        });
        ctx.assert.equal(patch.status, 200, `PATCH /account failed: ${patch.text}`);
        const getAcct = await ctx.http.get(`/t/${ctx.tenant}/account`);
        ctx.assert.equal(getAcct.status, 200);
        const acctBody = asObj(getAcct.json);
        ctx.assert.equal(acctBody.display_name, "Updated Centre");
        ctx.assert.equal(acctBody.username, username);

        const sessions = await ctx.http.get(`/t/${ctx.tenant}/account/sessions`);
        ctx.assert.equal(sessions.status, 200);
        const sesItems = asObj(sessions.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(sesItems.length >= 1, "expected at least one active session");

        const pwRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/password`, {
          current_password: account.password,
          new_password: nextPassword,
        });
        ctx.assert.equal(pwRes.status, 204);

        const relogin = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: nextPassword,
        });
        ctx.assert.equal(decodeJwtPayload(relogin.idToken).sub, account.id);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F04-05",
    name: "Third-party consent remembers authorized app and sign-in-copy serves localized phrases",
    featureId: "F04",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f04-consent",
        isThirdParty: true,
        scopes: ["openid", "profile", "email"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "f04-consent" });
      try {
        const flow = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const signInRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(signInRes.status, 200);
        const iState = asObj((await ctx.http.get(`/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}`)).json);
        ctx.assert.equal(iState.consent_required, true);

        const consentRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/consent`,
          { decision: "allow", remember: true },
        );
        ctx.assert.equal(consentRes.status, 200);
        const tok = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(asStr(asObj(consentRes.json).redirect_to)),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow.verifier,
        });
        ctx.assert.equal(decodeJwtPayload(asStr(tok.id_token)).sub, account.id);

        const appsRes = await ctx.http.get(`/t/${ctx.tenant}/account/authorized-apps`);
        ctx.assert.equal(appsRes.status, 200);
        const apps = asObj(appsRes.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(apps.some((a) => a.client_id === client.clientId), "authorized-apps must include consented client");

        const revokeApp = await ctx.http.delete(
          `/t/${ctx.tenant}/account/authorized-apps/${encodeURIComponent(client.clientId)}`,
        );
        ctx.assert.equal(revokeApp.status, 204);

        const expRes = await ctx.http.get(
          `/t/${ctx.tenant}/sign-in-experience?client_id=${encodeURIComponent(client.clientId)}`,
          { useJar: false },
        );
        ctx.assert.equal(expRes.status, 200);
        ctx.assert.equal(typeof asObj(expRes.json).password_min_length, "number");

        await ctx.fixtures.withSnapshot(
          {
            label: "sign-in-copy",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-copy", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              const langs = Array.isArray(snap.languages) ? (snap.languages as Array<Record<string, unknown>>) : [];
              const hadDe = langs.find((i) => i.language === "de");
              await ctx.http.patchJson(
                "/v1/sign-in-copy",
                { language: "de", phrases: hadDe ? (hadDe.phrases ?? {}) : {} },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            const patchCopy = await ctx.http.patchJson(
              "/v1/sign-in-copy",
              { language: "de", phrases: { "signIn.title": "Anmelden E2E" } },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(patchCopy.status, 200);
            const pubCopy = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=de`, { useJar: false });
            ctx.assert.equal(pubCopy.status, 200);
            ctx.assert.equal(asObj(asObj(pubCopy.json).phrases)["signIn.title"], "Anmelden E2E");
          },
        );
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F05: MFA (TOTP, Backup Codes, Trusted Device) & Brute-Force / Rate-Limit
  // =========================================================================
  {
    id: "T1-F05-01",
    name: "TOTP enrollment, sign-in challenge verification, and removal lifecycle",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f05-totp" });
      const account = await createTempAccount(ctx, adminToken, { label: "f05-totp" });
      try {
        await signInAndExchange(ctx, { client, email: account.email, password: account.password });
        const enroll = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(enroll.status, 200);
        const secret = asStr(asObj(enroll.json).secret);
        ctx.assert.includes(asStr(asObj(enroll.json).otpauth_url), "otpauth://totp/");

        const verifyEnroll = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
          code: totpCode(secret),
        });
        ctx.assert.equal(verifyEnroll.status, 200);
        ctx.assert.equal(asObj(verifyEnroll.json).enabled, true);

        ctx.http.jar.clear();
        const flow = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const s1 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(s1.status, 200);
        const s1Body = asObj(s1.json);
        ctx.assert.equal(s1Body.mfa_required, true);
        ctx.assert.includesItem(s1Body.factors as string[], "totp");

        const mfaVer = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/mfa/verify`,
          { code: totpCode(secret), factor: "totp" },
        );
        ctx.assert.equal(mfaVer.status, 200);
        const tok = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(asStr(asObj(mfaVer.json).redirect_to)),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier: flow.verifier,
        });
        ctx.assert.equal(decodeJwtPayload(asStr(tok.id_token)).sub, account.id);

        const delTotp = await ctx.http.delete(`/t/${ctx.tenant}/account/mfa/totp`);
        ctx.assert.equal(delTotp.status, 204);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F05-02",
    name: "MFA backup codes generate 10 codes, complete sign-in challenge, and decrement remaining count",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f05-bak" });
      const account = await createTempAccount(ctx, adminToken, { label: "f05-bak" });
      try {
        await signInAndExchange(ctx, { client, email: account.email, password: account.password });
        const enroll = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        const secret = asStr(asObj(enroll.json).secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });

        const gen = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/backup-codes`, {});
        ctx.assert.equal(gen.status, 200);
        const codes = asObj(gen.json).codes as string[];
        ctx.assert.equal(codes.length, 10);
        const firstCode = codes[0]!;

        ctx.http.jar.clear();
        const flow = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const s1 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.includesItem(asObj(s1.json).factors as string[], "backup_code");

        const mfaVer = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/mfa/verify`,
          { code: firstCode.toUpperCase(), factor: "backup_code" },
        );
        ctx.assert.equal(mfaVer.status, 200);
        const rem = await ctx.http.get(`/t/${ctx.tenant}/account/mfa/backup-codes`);
        ctx.assert.equal(rem.status, 200);
        ctx.assert.equal(asObj(rem.json).remaining, 9);

        const delBak = await ctx.http.delete(`/t/${ctx.tenant}/account/mfa/backup-codes`);
        ctx.assert.equal(delBak.status, 204);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F05-03",
    name: "Trusted device remember_device sets monaca_mfa_device cookie and bypasses next MFA challenge",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f05-dev" });
      const account = await createTempAccount(ctx, adminToken, { label: "f05-dev" });
      try {
        await signInAndExchange(ctx, { client, email: account.email, password: account.password });
        const enroll = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        const secret = asStr(asObj(enroll.json).secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });

        ctx.http.jar.clear();
        const flow1 = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        const mfaVer = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow1.interactionId)}/mfa/verify`,
          { code: totpCode(secret), factor: "totp", remember_device: true },
        );
        ctx.assert.equal(mfaVer.status, 200);
        ctx.assert.ok(ctx.http.jar.getCookie("monaca_mfa_device"), "expected monaca_mfa_device cookie in jar");

        const devicesRes = await ctx.http.get(`/t/${ctx.tenant}/account/mfa/devices`);
        ctx.assert.equal(devicesRes.status, 200);
        const devices = asObj(devicesRes.json).items as Array<Record<string, unknown>>;
        ctx.assert.equal(devices.length, 1);
        const devId = asStr(devices[0]!.id);

        // Next sign-in with trusted device cookie bypasses MFA
        const flow2 = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
          prompt: "login",
        });
        const s2 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow2.interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(s2.status, 200);
        ctx.assert.ok(typeof asObj(s2.json).redirect_to === "string", "trusted device should skip MFA challenge");

        const revDev = await ctx.http.delete(`/t/${ctx.tenant}/account/mfa/devices/${encodeURIComponent(devId)}`);
        ctx.assert.equal(revDev.status, 204);
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F05-04",
    name: "Mandatory MFA policy forces inline enrollment during sign-in",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f05-mand" });
      const account = await createTempAccount(ctx, adminToken, { label: "f05-mand" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "mfa_policy",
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
                  mfa_enabled: snap.mfa_enabled,
                  mfa_policy: snap.mfa_policy,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            const pRes = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { mfa_enabled: true, mfa_policy: "mandatory" },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(pRes.status, 200);

            const flow = await startAuthorizeInteraction(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              organization: ctx.org,
            });
            const s1 = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/sign-in`,
              { email: account.email, password: account.password },
            );
            ctx.assert.equal(s1.status, 200);
            ctx.assert.equal(asObj(s1.json).mfa_enrollment_required, true);

            const enr = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/mfa/enroll`,
              {},
            );
            ctx.assert.equal(enr.status, 200);
            const secret = asStr(asObj(enr.json).secret);

            const enrVer = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(flow.interactionId)}/mfa/enroll/verify`,
              { code: totpCode(secret) },
            );
            ctx.assert.equal(enrVer.status, 200);
            const tok = await exchangeAuthCode(ctx, {
              code: extractCodeFromRedirect(asStr(asObj(enrVer.json).redirect_to)),
              clientId: client.clientId,
              clientSecret: client.secret,
              redirectUri: client.redirectUri,
              verifier: flow.verifier,
            });
            ctx.assert.equal(decodeJwtPayload(asStr(tok.id_token)).sub, account.id);
          },
        );
      } finally {
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F05-05",
    name: "Rate limits API exposes 5 endpoint defaults and tracks per-client token quota",
    featureId: "F05",
    reqId: "R2 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f05-rl",
        scopes: ["openid"],
      });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "rate-limits",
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
          async (snap) => {
            const defaults = snap.defaults as Array<Record<string, unknown>>;
            ctx.assert.equal(defaults.length, 5);
            for (const ep of ["authorize", "token", "userinfo", "management", "sms"]) {
              ctx.assert.ok(defaults.some((d) => d.endpoint === ep), `Missing default rate limit for ${ep}`);
            }

            const patch = await ctx.http.patchJson(
              "/v1/rate-limits",
              { items: [{ endpoint: "token", client_id: client.clientId, limit: 5, window_secs: 60 }] },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(patch.status, 200);
            const items = asObj(patch.json).items as Array<Record<string, unknown>>;
            ctx.assert.ok(items.some((i) => i.client_id === client.clientId && i.limit === 5));

            const tok = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              { grant_type: "client_credentials", scope: "openid" },
              { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.secret!) } },
            );
            ctx.assert.equal(tok.status, 200);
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
    id: "T1-F06-01",
    name: "Organization CRUD, member re-roling/removal, and archive/reactivate lifecycle",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const slug = ctx.fixtures.prefix("f06-org").slice(0, 28).replace(/-+$/, "");
      const account = await createTempAccount(ctx, adminToken, { label: "f06-mem" });
      let orgId: string | undefined;
      try {
        const created = await ctx.http.postJson(
          "/v1/orgs",
          { slug },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(created.status, 201, `Create org failed: ${created.text}`);
        const orgBody = asObj(created.json);
        orgId = asStr(orgBody.id);
        ctx.assert.ok(orgId.startsWith("org_"));

        const bySlug = await ctx.http.get(`/v1/orgs/${slug}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        const byId = await ctx.http.get(`/v1/orgs/${orgId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(bySlug.status, 200);
        ctx.assert.equal(byId.status, 200);

        const addMem = await ctx.http.postJson(
          `/v1/orgs/${slug}/members`,
          { account_id: account.id, role: "member" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(addMem.status, 201);

        const patchMem = await ctx.http.patchJson(
          `/v1/orgs/${slug}/members/${encodeURIComponent(account.id)}`,
          { role: "admin" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(patchMem.status, 200);
        ctx.assert.equal(asObj(patchMem.json).role, "admin");

        const arch = await ctx.http.patchJson(
          `/v1/orgs/${slug}`,
          { state: "archived" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(arch.status, 200);
        ctx.assert.equal(asObj(arch.json).state, "archived");

        const react = await ctx.http.patchJson(
          `/v1/orgs/${slug}`,
          { state: "active" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(react.status, 200);
        ctx.assert.equal(asObj(react.json).state, "active");

        const delMem = await ctx.http.delete(`/v1/orgs/${slug}/members/${encodeURIComponent(account.id)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(delMem.status, 204);
      } finally {
        if (orgId) {
          await ctx.http.patchJson(
            `/v1/orgs/${encodeURIComponent(orgId)}`,
            { state: "archived" },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await deleteTempAccount(ctx, adminToken, account);
      }
    },
  },
  {
    id: "T1-F06-02",
    name: "Org email domain enables JIT membership upon sign-in",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const slug = ctx.fixtures.prefix("f06-dom").slice(0, 28).replace(/-+$/, "");
      const domain = `${slug}.e2e.test`;
      const client = await createTempClient(ctx, adminToken, { label: "f06-dom" });
      const account = await createTempAccount(ctx, adminToken, {
        label: "f06-dom",
        email: `jit-${crypto.randomUUID().slice(0, 6)}@${domain}`,
      });
      let orgId: string | undefined;
      try {
        const orgRes = await ctx.http.postJson(
          "/v1/orgs",
          { slug },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(orgRes.status, 201);
        orgId = asStr(asObj(orgRes.json).id);
        const addDom = await ctx.http.postJson(
          `/v1/orgs/${slug}/email-domains`,
          { domain },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(addDom.status, 201);

        const { idToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          organization: slug,
        });
        ctx.assert.equal(decodeJwtPayload(idToken).sub, account.id);

        const members = await ctx.http.get(`/v1/orgs/${slug}/members`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        const items = asObj(members.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(items.some((m) => m.account_id === account.id));

        const delDom = await ctx.http.delete(`/v1/orgs/${slug}/email-domains/${encodeURIComponent(domain)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(delDom.status, 204);
      } finally {
        if (orgId) {
          await ctx.http.patchJson(
            `/v1/orgs/${encodeURIComponent(orgId)}`,
            { state: "archived" },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F06-03",
    name: "Org invitation provisions membership with invited role on sign-in and clears invitation",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const slug = ctx.fixtures.prefix("f06-inv").slice(0, 28).replace(/-+$/, "");
      const client = await createTempClient(ctx, adminToken, { label: "f06-inv" });
      const account = await createTempAccount(ctx, adminToken, { label: "f06-inv" });
      let orgId: string | undefined;
      try {
        const orgRes = await ctx.http.postJson(
          "/v1/orgs",
          { slug },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(orgRes.status, 201);
        orgId = asStr(asObj(orgRes.json).id);
        const inv = await ctx.http.postJson(
          `/v1/orgs/${slug}/invitations`,
          { email: account.email, role: "admin" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(inv.status, 201);
        ctx.assert.ok(asStr(asObj(inv.json).id).startsWith("inv_"));

        await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          organization: slug,
        });

        const members = asObj(
          (await ctx.http.get(`/v1/orgs/${slug}/members`, { useJar: false, headers: { authorization: `Bearer ${adminToken}` } })).json,
        ).items as Array<Record<string, unknown>>;
        ctx.assert.ok(members.some((m) => m.account_id === account.id && m.role === "admin"));

        const invsAfter = asObj(
          (await ctx.http.get(`/v1/orgs/${slug}/invitations`, { useJar: false, headers: { authorization: `Bearer ${adminToken}` } })).json,
        ).items as Array<Record<string, unknown>>;
        ctx.assert.ok(!invsAfter.some((i) => i.email === account.email), "accepted invitation should be consumed");
      } finally {
        if (orgId) {
          await ctx.http.patchJson(
            `/v1/orgs/${encodeURIComponent(orgId)}`,
            { state: "archived" },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F06-04",
    name: "Tenant roles and org roles project roles/org_roles into id_token and grant custom scopes",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f06-rbac",
        scopes: ["openid", "profile", "tools:read", "tools:write"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "f06-rbac" });
      const tenantRoleName = ctx.fixtures.prefix("trole");
      const orgRoleName = ctx.fixtures.prefix("orole");
      let tenantRoleId: string | undefined;
      let orgRoleId: string | undefined;
      try {
        const tr = await ctx.http.postJson(
          "/v1/roles",
          { name: tenantRoleName, description: "E2E tenant role", permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(tr.status, 201);
        tenantRoleId = asStr(asObj(tr.json).id);
        ctx.fixtures.registerCleanup(`delete tenant role ${tenantRoleId}`, async () => {
          const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(tenantRoleId!)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${tok}` },
          });
        });

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(tenantRoleId)}`,
              {},
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
          ).status,
          204,
        );

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              `/v1/orgs/${ctx.org}/members`,
              { account_id: account.id, role: "member" },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
          ).status,
          201,
        );
        const or = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/roles`,
          { name: orgRoleName, description: "E2E org role", scopes: ["tools:write"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(or.status, 201);
        orgRoleId = asStr(asObj(or.json).id);
        ctx.fixtures.registerCleanup(`delete org role ${orgRoleId}`, async () => {
          const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
          await ctx.http.delete(`/v1/orgs/${ctx.org}/roles/${encodeURIComponent(orgRoleId!)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${tok}` },
          });
        });

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              `/v1/orgs/${ctx.org}/members/${encodeURIComponent(account.id)}/roles`,
              { role_id: orgRoleId },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
          ).status,
          204,
        );

        const { accessToken, idToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid tools:read tools:write",
          organization: ctx.org,
        });
        const atClaims = decodeJwtPayload(accessToken);
        ctx.assert.includesItem(atClaims.scope as string[], "tools:read");
        ctx.assert.includesItem(atClaims.scope as string[], "tools:write");

        const idClaims = decodeJwtPayload(idToken);
        ctx.assert.includesItem(idClaims.roles as string[], tenantRoleName);
        ctx.assert.includesItem(idClaims.org_roles as string[], orgRoleName);
      } finally {
        if (orgRoleId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/roles/${encodeURIComponent(orgRoleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/orgs/${ctx.org}/members/${encodeURIComponent(account.id)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        if (tenantRoleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(tenantRoleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F06-05",
    name: "Usage snapshot tracks accounts/logins and API resource registration sets token aud",
    featureId: "F06",
    reqId: "R3 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resIdUrl = `https://api-${ctx.fixtures.prefix("res")}.e2e.test/v1`;
      let resourceRowId: string | undefined;
      const client = await createTempClient(ctx, adminToken, {
        label: "f06-res",
        scopes: ["openid", "tools:read"],
      });
      const roleName = ctx.fixtures.prefix("resrole");
      let roleId: string | undefined;
      const account = await createTempAccount(ctx, adminToken, { label: "f06-res" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "usage",
            get: async () => {
              const r = await ctx.http.get("/v1/usage", {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asObj(r.json);
            },
            restore: async (snap) => {
              const quota = asObj(snap.users).quota;
              await ctx.http.patchJson(
                "/v1/usage",
                { max_accounts: typeof quota === "number" ? quota : null },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async (snap) => {
            const total = asObj(snap.users).total as number;
            ctx.assert.ok(total >= 1);
            const setQuota = await ctx.http.patchJson(
              "/v1/usage",
              { max_accounts: total + 5 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(setQuota.status, 200);
            ctx.assert.equal(asObj(asObj(setQuota.json).users).remaining, 5);
          },
        );

        const resCreate = await ctx.http.postJson(
          "/v1/resources",
          { name: "E2E Resource", identifier: resIdUrl, scopes: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(resCreate.status, 201);
        resourceRowId = asStr(asObj(resCreate.json).id);
        ctx.fixtures.registerCleanup(`delete resource ${resourceRowId}`, async () => {
          const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
          await ctx.http.delete(`/v1/resources/${encodeURIComponent(resourceRowId!)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${tok}` },
          });
        });

        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "res role", permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = asStr(asObj(roleRes.json).id);
        await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );

        const { accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid tools:read",
          resource: resIdUrl,
        });
        ctx.assert.equal(decodeJwtPayload(accessToken).aud, resIdUrl);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (resourceRowId) {
          await ctx.http.delete(`/v1/resources/${encodeURIComponent(resourceRowId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F07: AI Agent Identity, Keys, Grants & Single-Hop Delegated Token
  // =========================================================================
  {
    id: "T1-F07-01",
    name: "Agent, ES256 key, and grant creation return typed agt_/agk_/grt_ records",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f07-crud",
        scopes: ["tools:read"],
        resource,
      });
      try {
        ctx.assert.ok(setup.agentId.startsWith("agt_"));
        ctx.assert.ok(setup.keyId.startsWith("agk_"));
        ctx.assert.ok(setup.grantId.startsWith("grt_"));

        const agents = asObj(
          (await ctx.http.get(`/v1/orgs/${ctx.org}/agents`, { useJar: false, headers: { authorization: `Bearer ${adminToken}` } })).json,
        ).items as Array<Record<string, unknown>>;
        ctx.assert.ok(agents.some((a) => a.id === setup.agentId));

        const grants = asObj(
          (await ctx.http.get(`/v1/orgs/${ctx.org}/grants`, { useJar: false, headers: { authorization: `Bearer ${adminToken}` } })).json,
        ).items as Array<Record<string, unknown>>;
        ctx.assert.ok(grants.some((g) => g.id === setup.grantId && g.resource === resource));
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F07-02",
    name: "private_key_jwt agent token exchange mints delegated at+jwt with act, grant_id, and 300s TTL",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f07-tok",
        scopes: ["tools:read"],
        resource,
      });
      try {
        const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint,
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
        ctx.assert.equal(tokRes.status, 200, `Agent token failed: ${tokRes.text}`);
        const body = asObj(tokRes.json);
        const claims = decodeJwtPayload(asStr(body.access_token));
        ctx.assert.equal(claims.sub, setup.account.id);
        ctx.assert.equal(asObj(claims.act).sub, setup.agentId);
        ctx.assert.equal(claims.grant_id, setup.grantId);
        ctx.assert.equal(claims.aud, resource);
        ctx.assert.equal((claims.exp as number) - (claims.iat as number), 300);
        ctx.assert.includesItem(claims.scope as string[], "tools:read");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F07-03",
    name: "Agent token exchange attenuates requested scopes to strict subset of grant.scopes",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f07-atten",
        scopes: ["tools:read", "tools:write"],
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
        const scopes = decodeJwtPayload(asStr(asObj(tokRes.json).access_token)).scope as string[];
        ctx.assert.equal(scopes.length, 1);
        ctx.assert.equal(scopes[0], "tools:read");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F07-04",
    name: "Agent key rotation registers a second ES256 key and revokes the old key cleanly",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f07-krot",
        scopes: ["tools:read"],
        resource,
      });
      const key2 = await generateEs256KeyPair("kid-rotated");
      let keyId2: string | undefined;
      try {
        const reg2 = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(setup.agentId)}/keys`,
          { public_jwk: key2.publicJwk, alg: "ES256", kid: key2.kid },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(reg2.status, 201);
        keyId2 = asStr(asObj(reg2.json).id);

        const del1 = await ctx.http.delete(
          `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(setup.agentId)}/keys/${encodeURIComponent(setup.keyId)}`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(del1.status, 204);

        const assertion = await signClientAssertion({
          clientId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: key2.privateKey,
          kid: key2.kid,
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
      } finally {
        if (keyId2) {
          await ctx.http.delete(
            `/v1/orgs/${ctx.org}/agents/${encodeURIComponent(setup.agentId)}/keys/${encodeURIComponent(keyId2)}`,
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F07-05",
    name: "Grant expires_at caps delegated token TTL below the 300s default",
    featureId: "F07",
    reqId: "R6 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const expiresAt = new Date(Date.now() + 90_000).toISOString();
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f07-ttl",
        scopes: ["tools:read"],
        resource,
        expiresAt,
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
        const claims = decodeJwtPayload(asStr(asObj(tokRes.json).access_token));
        const ttl = (claims.exp as number) - (claims.iat as number);
        ctx.assert.ok(ttl > 0 && ttl <= 95, `Expected TTL capped <=95s, got ${ttl}`);
      } finally {
        await setup.cleanup();
      }
    },
  },

  // =========================================================================
  // F08: JCS + SHA-256 Dual Audit Chains & Verify Endpoint
  // =========================================================================
  {
    id: "T1-F08-01",
    name: "Tenant audit chain records tenant mutations with SHA-256 hash/prev_hash linkage",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f08-ten" });
      await deleteTempClient(ctx, adminToken, client.id);

      const res = await ctx.http.get("/v1/audit?limit=50", {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      ctx.assert.equal(res.status, 200);
      const body = asObj(res.json);
      const head = asObj(body.head);
      ctx.assert.ok(typeof head.seq === "number" && head.seq >= 2);
      ctx.assert.match(asStr(head.hash), /^[0-9a-f]{64}$/);
      const items = body.items as Array<Record<string, unknown>>;
      ctx.assert.ok(items.some((e) => e.action === "client.created" && asObj(e.payload).client_id === client.clientId));
      ctx.assert.ok(items.some((e) => e.action === "client.deleted" && asObj(e.payload).client_id === client.clientId));
      for (const item of items) {
        ctx.assert.match(asStr(item.hash), /^[0-9a-f]{64}$/);
      }
    },
  },
  {
    id: "T1-F08-02",
    name: "Tenant audit supports action/action_prefix/from/to/before filters without mutating chain head",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f08-filt" });
      await deleteTempClient(ctx, adminToken, client.id);

      const from = new Date(Date.now() - 300_000).toISOString();
      const to = new Date(Date.now() + 60_000).toISOString();
      const q1 = new URLSearchParams({ action_prefix: "client.", from, to, limit: "2" });
      const r1 = await ctx.http.get(`/v1/audit?${q1}`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      ctx.assert.equal(r1.status, 200);
      const b1 = asObj(r1.json);
      const head1 = asObj(b1.head).seq as number;
      const items1 = b1.items as Array<Record<string, unknown>>;
      ctx.assert.ok(items1.length >= 1 && items1.every((i) => asStr(i.action).startsWith("client.")));

      const beforeSeq = b1.next;
      if (typeof beforeSeq === "number") {
        const r2 = await ctx.http.get(`/v1/audit?action=client.created&before=${beforeSeq}&limit=5`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(r2.status, 200);
        const b2 = asObj(r2.json);
        ctx.assert.equal(asObj(b2.head).seq, head1, "GET /v1/audit must be read-only");
        for (const item of b2.items as Array<Record<string, unknown>>) {
          ctx.assert.ok((item.seq as number) < beforeSeq);
        }
      }
    },
  },
  {
    id: "T1-F08-03",
    name: "Org audit chain records agent delegation events and filters by grant_id and jti",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f08-org",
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
        const jti = asStr(decodeJwtPayload(asStr(asObj(tokRes.json).access_token)).jti);

        const byGrant = await ctx.http.get(
          `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(setup.grantId)}`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(byGrant.status, 200);
        const items = asObj(byGrant.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(items.some((e) => e.action === "grant.created"));
        ctx.assert.ok(items.some((e) => e.action === "agent.token.issued" && e.jti === jti));

        const byJti = await ctx.http.get(`/v1/orgs/${ctx.org}/audit?jti=${encodeURIComponent(jti)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(byJti.status, 200);
        const jtiItems = asObj(byJti.json).items as Array<Record<string, unknown>>;
        ctx.assert.equal(jtiItems.length, 1);
        const chain = jtiItems[0]!.actor_chain as Array<Record<string, unknown>>;
        ctx.assert.ok(chain.some((a) => a.id === setup.account.id));
        ctx.assert.ok(chain.some((a) => a.id === setup.agentId));
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F08-04",
    name: "Org audit verify endpoint recomputes full SHA-256 chain and returns valid: true",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.get(`/v1/orgs/${ctx.org}/audit/verify`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
      ctx.assert.equal(res.status, 200);
      const body = asObj(res.json);
      ctx.assert.equal(body.valid, true);
      ctx.assert.equal(body.first_broken, null);
      const head = asObj(body.head);
      ctx.assert.ok(typeof head.seq === "number" && head.seq >= 1);
      ctx.assert.equal(body.checked, head.seq);
    },
  },
  {
    id: "T1-F08-05",
    name: "management:read role permits reading tenant audit, org audit, and bounded verify",
    featureId: "F08",
    reqId: "R7 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, {
        label: "f08-read",
        scopes: ["openid", "management:read"],
      });
      const account = await createTempAccount(ctx, adminToken, { label: "f08-read" });
      const roleName = ctx.fixtures.prefix("audread");
      let roleId: string | undefined;
      try {
        const rr = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Audit reader", permissions: ["management:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rr.status, 201);
        roleId = asStr(asObj(rr.json).id);
        await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );

        const { accessToken } = await signInAndExchange(ctx, {
          client,
          email: account.email,
          password: account.password,
          scope: "openid management:read",
          resource: `${ctx.baseUrl}/v1`,
        });
        const h = { authorization: `Bearer ${accessToken}` };
        const tAud = await ctx.http.get("/v1/audit?limit=5", { useJar: false, headers: h });
        ctx.assert.equal(tAud.status, 200);
        const oAud = await ctx.http.get(`/v1/orgs/${ctx.org}/audit?limit=5`, { useJar: false, headers: h });
        ctx.assert.equal(oAud.status, 200);
        const headSeq = asObj(asObj(oAud.json).head).seq as number;
        const ver = await ctx.http.get(`/v1/orgs/${ctx.org}/audit/verify?from=1&to=${headSeq}`, {
          useJar: false,
          headers: h,
        });
        ctx.assert.equal(ver.status, 200);
        ctx.assert.equal(asObj(ver.json).valid, true);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, account);
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F09: Gateway BFF (/bff/*) & MCP Resource Guard (/mcp/demo)
  // =========================================================================
  {
    id: "T1-F09-01",
    name: "Gateway BFF /bff/session and /bff/api/session report unauthenticated snapshot cleanly",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const s1 = await ctx.http.get("/bff/session");
      if (s1.status === 404) {
        ctx.skip("Origin does not mount /bff/session");
      }
      ctx.assert.equal(s1.status, 200);
      const b1 = asObj(s1.json);
      ctx.assert.equal(b1.authenticated, false);
      ctx.assert.equal(b1.management, "none");
      ctx.assert.ok(Array.isArray(b1.orgs));

      const s2 = await ctx.http.get("/bff/api/session");
      ctx.assert.equal(s2.status, 200);
      ctx.assert.equal(asObj(s2.json).authenticated, false);
    },
  },
  {
    id: "T1-F09-02",
    name: "Gateway BFF /bff/login issues 302 PKCE authorize redirect targeting /v1 resource",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/bff/login");
      if (res.status === 404) {
        ctx.skip("Origin does not mount /bff/login");
      }
      ctx.assert.equal(res.status, 302);
      const loc = new URL(res.location!, ctx.baseUrl);
      ctx.assert.includes(loc.pathname, "/oauth2/authorize");
      ctx.assert.equal(loc.searchParams.get("response_type"), "code");
      ctx.assert.equal(loc.searchParams.get("code_challenge_method"), "S256");
      ctx.assert.ok(loc.searchParams.get("state"), "expected state parameter");
      ctx.assert.ok(loc.searchParams.get("nonce"), "expected nonce parameter");
      ctx.assert.includes(loc.searchParams.get("resource") ?? "", "/v1");
    },
  },
  {
    id: "T1-F09-03",
    name: "Gateway BFF full login -> /bff/callback -> /bff/api proxy -> /bff/logout lifecycle",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const loginRes = await ctx.http.get("/bff/login");
      if (loginRes.status === 404) {
        ctx.skip("Origin does not mount /bff/login");
      }
      ctx.assert.equal(loginRes.status, 302);
      const authUrl = new URL(loginRes.location!, ctx.baseUrl);
      const match = /^\/t\/([^/]+)\//.exec(authUrl.pathname);
      const redirectTenant = match?.[1];
      if (!redirectTenant || redirectTenant !== ctx.tenant) {
        ctx.skip(`Gateway /bff/login targets tenant "${String(redirectTenant)}", isolated run uses "${ctx.tenant}"`);
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, { label: "f09-bff" });
      const roleName = ctx.fixtures.prefix("bffread");
      let roleId: string | undefined;
      try {
        const rr = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "BFF reader", permissions: ["management:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rr.status, 201);
        roleId = asStr(asObj(rr.json).id);
        await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );

        const authRes = await ctx.http.get(authUrl.toString());
        ctx.assert.equal(authRes.status, 302);
        const iid = extractInteractionId(authRes, ctx.baseUrl);
        const signIn = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(signIn.status, 200);
        const cbUrl = new URL(asStr(asObj(signIn.json).redirect_to));
        const cbRes = await ctx.http.get(`/bff/callback${cbUrl.search}`);
        ctx.assert.equal(cbRes.status, 302);

        const sess = await ctx.http.get("/bff/session");
        ctx.assert.equal(sess.status, 200);
        const sBody = asObj(sess.json);
        ctx.assert.equal(sBody.authenticated, true);
        ctx.assert.equal(sBody.account_id, account.id);
        ctx.assert.equal(sBody.management, "read");

        const apiRes = await ctx.http.get("/bff/api/accounts?limit=5");
        ctx.assert.equal(apiRes.status, 200);
        ctx.assert.ok(Array.isArray(asObj(apiRes.json).items));

        const logout = await ctx.http.postJson("/bff/logout", {});
        ctx.assert.equal(logout.status, 204);
        const after = await ctx.http.get("/bff/session");
        ctx.assert.equal(asObj(after.json).authenticated, false);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, account);
      }
    },
  },
  {
    id: "T1-F09-04",
    name: "MCP demo publishes RFC 9728 Protected Resource Metadata",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo", { useJar: false });
      if (res.status === 404) {
        ctx.skip("Origin does not mount /.well-known/oauth-protected-resource/mcp/demo");
      }
      ctx.assert.equal(res.status, 200);
      const body = asObj(res.json);
      ctx.assert.includes(asStr(body.resource), "/mcp/demo");
      ctx.assert.ok(Array.isArray(body.authorization_servers) && body.authorization_servers.length >= 1);
      ctx.assert.includesItem(body.scopes_supported as string[], "tools:read");
      ctx.assert.includesItem(body.scopes_supported as string[], "tools:write");
      ctx.assert.includesItem(body.bearer_methods_supported as string[], "header");
    },
  },
  {
    id: "T1-F09-05",
    name: "MCP resource guard allows tools/call list_notes with delegated tools:read agent token",
    featureId: "F09",
    reqId: "R9 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    run: async (ctx: TestContext) => {
      const prm = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo", { useJar: false });
      if (prm.status === 404) {
        ctx.skip("Origin does not mount /mcp/demo");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      const setup = await createAgentSetup(ctx, adminToken, {
        label: "f09-mcp",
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
        const accessToken = asStr(asObj(tokRes.json).access_token);

        const mcpRes = await ctx.http.postJson(
          "/mcp/demo",
          {
            jsonrpc: "2.0",
            id: crypto.randomUUID(),
            method: "tools/call",
            params: { name: "list_notes", arguments: {} },
          },
          {
            useJar: false,
            headers: {
              accept: "application/json, text/event-stream",
              authorization: `Bearer ${accessToken}`,
            },
          },
        );
        if (mcpRes.status === 404) {
          ctx.skip("Origin does not mount /mcp/demo");
        }
        ctx.assert.equal(mcpRes.status, 200, `MCP list_notes failed: ${mcpRes.text}`);
        const result = asObj(asObj(mcpRes.json).result);
        ctx.assert.notEqual(result.isError, true);
        ctx.assert.ok(Array.isArray(result.content));
      } finally {
        await setup.cleanup();
      }
    },
  },

  // =========================================================================
  // F10: SAML 2.0 SP Federation & OIDC SSO / Generic Social
  // =========================================================================
  {
    id: "T1-F10-01",
    name: "SAML connector creation publishes valid SP metadata with ACS POST and Redirect/POST SLO",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connId = ctx.fixtures.prefix("saml1").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const domain = `${connId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete saml connector ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      });
      try {
        const created = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "Okta E2E",
            metadata_xml: buildSamlIdpMetadata({
              entityId: idpEntity,
              ssoUrl: `https://idp-${connId}.e2e.test/sso`,
              sloUrl: `https://idp-${connId}.e2e.test/slo`,
            }),
            email_domains: [domain],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(created.status, 201, `Create SAML connector failed: ${created.text}`);
        const cBody = asObj(created.json);
        ctx.assert.equal(cBody.connector_id, connId);
        ctx.assert.includes(asStr(cBody.acs_url), `/t/${ctx.tenant}/sso/${connId}/acs`);
        ctx.assert.includes(asStr(cBody.slo_url), `/t/${ctx.tenant}/sso/${connId}/slo`);

        const meta = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/metadata`, { useJar: false });
        ctx.assert.equal(meta.status, 200);
        ctx.assert.includes((meta.headers.get("content-type") ?? "").toLowerCase(), "samlmetadata");
        ctx.assert.includes(meta.text, 'WantAssertionsSigned="true"');
        ctx.assert.includes(meta.text, "HTTP-POST");
        ctx.assert.includes(meta.text, "HTTP-Redirect");
        ctx.assert.ok(!meta.text.includes("KeyDescriptor"), "SP metadata must not publish KeyDescriptor");
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F10-02",
    name: "SAML 2.0 full SSO login validates signed assertion at ACS and mints OIDC tokens",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f10-saml" });
      const connId = ctx.fixtures.prefix("saml2").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const domain = `${connId}.e2e.test`;
      const samlEmail = `alice@${domain}`;
      let createdAccountId: string | undefined;
      ctx.fixtures.registerCleanup(`delete saml2 ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      });
      try {
        const cRes = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "SAML Flow",
            metadata_xml: buildSamlIdpMetadata({
              entityId: idpEntity,
              ssoUrl: `https://idp-${connId}.e2e.test/sso`,
              sloUrl: `https://idp-${connId}.e2e.test/slo`,
            }),
            email_domains: [domain],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(cRes.status, 201);
        const cBody = asObj(cRes.json);
        const acsUrl = asStr(cBody.acs_url);
        const spEntityId = asStr(cBody.sp_metadata_url);

        const { interactionId, verifier } = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const ssoAuth = await ctx.http.get(
          `/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(interactionId)}`,
        );
        ctx.assert.equal(ssoAuth.status, 302);
        const idpUrl = new URL(ssoAuth.location!);
        const samlReqB64 = idpUrl.searchParams.get("SAMLRequest");
        const relayState = idpUrl.searchParams.get("RelayState");
        ctx.assert.ok(samlReqB64 && relayState, "expected SAMLRequest and RelayState");
        ctx.assert.equal(idpUrl.searchParams.get("Signature"), null, "AuthnRequest must be unsigned");

        const authnXml = inflateSamlRedirect(samlReqB64!);
        const idMatch = /\bID="([^"]+)"/.exec(authnXml);
        ctx.assert.ok(idMatch?.[1], `Could not find AuthnRequest ID in ${authnXml}`);

        const signedResp = buildSignedSamlResponse({
          issuer: idpEntity,
          inResponseTo: idMatch![1]!,
          recipient: acsUrl,
          audience: spEntityId,
          nameId: samlEmail,
          email: samlEmail,
          emailVerified: true,
        });
        const acsRes = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodeSamlPost(signedResp),
          RelayState: relayState!,
        });
        ctx.assert.equal(acsRes.status, 302, `SAML ACS failed: ${acsRes.text}`);
        const code = extractCodeFromRedirect(asStr(acsRes.location));
        const tok = await exchangeAuthCode(ctx, {
          code,
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier,
        });
        const idClaims = decodeJwtPayload(asStr(tok.id_token));
        ctx.assert.equal(idClaims.email, samlEmail);
        createdAccountId = asStr(idClaims.sub);
      } finally {
        if (createdAccountId) {
          await deleteTempAccount(ctx, adminToken, { id: createdAccountId, email: samlEmail });
        }
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F10-03",
    name: "SAML Single Logout handles signed HTTP-Redirect and HTTP-POST LogoutRequest and clears session",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connId = ctx.fixtures.prefix("saml3").slice(0, 28);
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const idpSloUrl = `https://idp-${connId}.e2e.test/slo`;
      const domain = `${connId}.e2e.test`;
      ctx.fixtures.registerCleanup(`delete saml3 ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      });
      try {
        const cRes = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "SAML SLO",
            metadata_xml: buildSamlIdpMetadata({
              entityId: idpEntity,
              ssoUrl: `https://idp-${connId}.e2e.test/sso`,
              sloUrl: idpSloUrl,
            }),
            email_domains: [domain],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(cRes.status, 201);
        const sloUrl = asStr(asObj(cRes.json).slo_url);

        const redirectQuery = buildSignedLogoutRequestRedirectQuery({
          issuer: idpEntity,
          destination: sloUrl,
          nameId: `slo-user@${domain}`,
          relayState: "rs-redir",
        });
        const redirRes = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/slo?${redirectQuery}`);
        ctx.assert.equal(redirRes.status, 302, `SAML Redirect SLO failed: ${redirRes.text}`);
        const redirLoc = new URL(redirRes.location!);
        ctx.assert.equal(redirLoc.origin, new URL(idpSloUrl).origin);
        const respXml = inflateSamlRedirect(asStr(redirLoc.searchParams.get("SAMLResponse")));
        ctx.assert.includes(respXml, "urn:oasis:names:tc:SAML:2.0:status:Success");

        const postXml = buildSignedLogoutRequestPost({
          issuer: idpEntity,
          destination: sloUrl,
          nameId: `slo-user2@${domain}`,
        });
        const postRes = await ctx.http.postForm(`/t/${ctx.tenant}/sso/${connId}/slo`, {
          SAMLRequest: encodeSamlPost(postXml),
          RelayState: "rs-post",
        });
        ctx.assert.equal(postRes.status, 200, `SAML POST SLO failed: ${postRes.text}`);
        ctx.assert.includes(postRes.text, "SAMLResponse");

        const spLogout = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/logout`);
        ctx.assert.equal(spLogout.status, 302);
      } finally {
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F10-04",
    name: "Enterprise OIDC SSO connector routes by domain and completes full round-trip",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f10-oidc" });
      const connId = ctx.fixtures.prefix("oidc").slice(0, 28);
      const domain = `${connId}.e2e.test`;
      const ssoEmail = `oidcuser@${domain}`;
      let createdAccountId: string | undefined;

      let seenNonce = "";
      const mockIdp = Bun.serve({
        port: 0,
        hostname: "127.0.0.1",
        async fetch(req) {
          const u = new URL(req.url);
          if (u.pathname === "/authorize") {
            seenNonce = u.searchParams.get("nonce") ?? "";
            const cb = new URL(u.searchParams.get("redirect_uri")!);
            cb.searchParams.set("code", "mock-oidc-code");
            cb.searchParams.set("state", u.searchParams.get("state")!);
            return Response.redirect(cb.toString(), 302);
          }
          if (u.pathname === "/token") {
            return Response.json({
              access_token: "mock-oidc-at",
              token_type: "Bearer",
              expires_in: 300,
              id_token: "",
            });
          }
          if (u.pathname === "/userinfo") {
            return Response.json({
              sub: `idp-sub-${connId}`,
              email: ssoEmail,
              email_verified: true,
              name: "OIDC User",
              nonce: seenNonce,
            });
          }
          return new Response("not found", { status: 404 });
        },
      });
      const idpBase = `http://127.0.0.1:${mockIdp.port}`;

      ctx.fixtures.registerCleanup(`delete sso connector ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      });
      try {
        const created = await ctx.http.postJson(
          "/v1/sso-connectors",
          {
            connector_id: connId,
            display_name: "Mock OIDC IdP",
            issuer: idpBase,
            authorize_url: `${idpBase}/authorize`,
            token_url: `${idpBase}/token`,
            userinfo_url: `${idpBase}/userinfo`,
            client_id: "idp-client",
            client_secret: "idp-secret",
            scopes: ["openid", "profile", "email"],
            email_domains: [domain],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(created.status, 201, `Create OIDC SSO connector failed: ${created.text}`);

        const lookup = await ctx.http.get(
          `/t/${ctx.tenant}/sso-connectors?email=${encodeURIComponent(ssoEmail)}`,
          { useJar: false },
        );
        ctx.assert.equal(lookup.status, 200);
        const items = asObj(lookup.json).items as Array<Record<string, unknown>>;
        ctx.assert.ok(items.some((i) => i.connector_id === connId));

        const { interactionId, verifier, state } = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const finalRedirect = await followUntilRedirectUri(
          ctx,
          `/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(interactionId)}`,
          client.redirectUri,
          8,
        );
        ctx.assert.equal(finalRedirect.status, 302, "Expected 302 redirect back to client redirect_uri after OIDC SSO");
        ctx.assert.ok(finalRedirect.location, "Expected redirect back to client redirect_uri after OIDC SSO");
        const callbackUrl = new URL(finalRedirect.location!);
        ctx.assert.equal(callbackUrl.searchParams.get("state"), state, "Expected matching state in OIDC SSO callback Location");
        const code = extractCodeFromRedirect(finalRedirect.location!);
        const tok = await exchangeAuthCode(ctx, {
          code,
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier,
        });
        const idClaims = decodeJwtPayload(asStr(tok.id_token));
        ctx.assert.equal(idClaims.email, ssoEmail);
        createdAccountId = asStr(idClaims.sub);
      } finally {
        mockIdp.stop(true);
        if (createdAccountId) {
          await deleteTempAccount(ctx, adminToken, { id: createdAccountId, email: ssoEmail });
        }
        await ctx.http.delete(`/v1/sso-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F10-05",
    name: "Generic social connector signs in, creates account, and supports account unlink",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, { label: "f10-soc" });
      const connId = ctx.fixtures.prefix("soc").slice(0, 28);
      const socEmail = ctx.fixtures.email("f10-soc");
      let createdAccountId: string | undefined;

      const mockSocial = Bun.serve({
        port: 0,
        hostname: "127.0.0.1",
        fetch(req) {
          const u = new URL(req.url);
          if (u.pathname === "/authorize") {
            const cb = new URL(u.searchParams.get("redirect_uri")!);
            cb.searchParams.set("code", "mock-soc-code");
            cb.searchParams.set("state", u.searchParams.get("state")!);
            return Response.redirect(cb.toString(), 302);
          }
          if (u.pathname === "/token") {
            return Response.json({ access_token: "mock-soc-at", token_type: "Bearer" });
          }
          if (u.pathname === "/userinfo") {
            return Response.json({
              sub: `soc-sub-${connId}`,
              email: socEmail,
              email_verified: true,
              name: "Social User",
            });
          }
          return new Response("not found", { status: 404 });
        },
      });
      const socBase = `http://127.0.0.1:${mockSocial.port}`;

      ctx.fixtures.registerCleanup(`delete social connector ${connId}`, async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      });
      try {
        const cRes = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connId,
            provider: "generic",
            display_name: "Generic OAuth2",
            link_policy: "auto_link_verified_email",
            authorize_url: `${socBase}/authorize`,
            token_url: `${socBase}/token`,
            userinfo_url: `${socBase}/userinfo`,
            client_id: "soc-client",
            client_secret: "soc-secret-super-hidden",
            scopes: ["openid", "profile", "email"],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(cRes.status, 201, `Create social connector failed: ${cRes.text}`);

        const pubList = await ctx.http.get(`/t/${ctx.tenant}/connectors`, { useJar: false });
        ctx.assert.equal(pubList.status, 200);
        ctx.assert.ok(!pubList.text.includes("soc-secret-super-hidden"));

        const { interactionId, verifier, state } = await startAuthorizeInteraction(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          organization: ctx.org,
        });
        const finalRedirect = await followUntilRedirectUri(
          ctx,
          `/t/${ctx.tenant}/connectors/${connId}/authorize?interaction=${encodeURIComponent(interactionId)}`,
          client.redirectUri,
          8,
        );
        ctx.assert.equal(finalRedirect.status, 302, "Expected 302 redirect back to client redirect_uri after social login");
        ctx.assert.ok(finalRedirect.location, "Expected redirect back to client redirect_uri after social login");
        const callbackUrl = new URL(finalRedirect.location!);
        ctx.assert.equal(callbackUrl.searchParams.get("state"), state, "Expected matching state in social callback Location");
        const tok = await exchangeAuthCode(ctx, {
          code: extractCodeFromRedirect(finalRedirect.location!),
          clientId: client.clientId,
          clientSecret: client.secret,
          redirectUri: client.redirectUri,
          verifier,
        });
        const idClaims = decodeJwtPayload(asStr(tok.id_token));
        ctx.assert.equal(idClaims.email, socEmail);
        createdAccountId = asStr(idClaims.sub);

        const acct = await ctx.http.get(`/t/${ctx.tenant}/account`);
        ctx.assert.equal(acct.status, 200);
        const socialLinks = asObj(acct.json).social as Array<Record<string, unknown>>;
        ctx.assert.ok(socialLinks.some((s) => s.connector === connId));

        const unlink = await ctx.http.delete(`/t/${ctx.tenant}/account/social/${encodeURIComponent(connId)}`);
        ctx.assert.equal(unlink.status, 204);
      } finally {
        mockSocial.stop(true);
        if (createdAccountId) {
          await deleteTempAccount(ctx, adminToken, { id: createdAccountId, email: socEmail });
        }
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteTempClient(ctx, adminToken, client.id);
      }
    },
  },
];
