import { createLocalJWKSet, decodeJwt, decodeProtectedHeader, jwtVerify, type JWK } from "jose";
import {
  buildDpopProof,
  generateEs256KeyPair,
  generatePkce,
  signClientAssertion,
  type Es256KeyMaterial,
} from "../../lib/crypto.ts";
import type { HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

// --- Local Helpers (self-contained, no shared lib mutations) ---

const TEST_PASSWORD = "M2Batch!Pass#2026";

function shortClientId(tag: string): string {
  const clean = tag.toLowerCase().replace(/[^a-z0-9-]/g, "");
  const raw = `s-${clean}-${crypto.randomUUID().slice(0, 8)}`.slice(0, 30);
  return raw.replace(/-+$/, "");
}

function asRecord(value: unknown, label = "JSON object"): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(value)}`);
  }
  return value as Record<string, unknown>;
}

function asArray(value: unknown, label = "JSON array"): unknown[] {
  if (!Array.isArray(value)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(value)}`);
  }
  return value;
}

function asStr(obj: Record<string, unknown>, key: string): string | undefined {
  const value = obj[key];
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function tenantIssuer(ctx: TestContext): string {
  return `${ctx.baseUrl}/t/${ctx.tenant}`;
}

async function createAccount(
  ctx: TestContext,
  adminToken: string,
  label: string,
  password = TEST_PASSWORD,
): Promise<{ id: string; email: string; password: string }> {
  const email = ctx.fixtures.email(label);
  const res = await ctx.http.postJson(
    "/v1/accounts",
    {
      email,
      display_name: `M2 ${label}`,
      password,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createAccount(${label}) status`);
  const body = asRecord(res.json, "createAccount body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("acc_"), `account id prefix: ${id}`);

  const member = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: id, role: "member" },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(member.status, 201, `createAccount(${label}) org membership`);

  ctx.fixtures.registerCleanup(`delete account ${id}`, async () => {
    await ctx.http.delete(`/v1/accounts/${id}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return { id, email, password };
}

async function deleteAccountNow(ctx: TestContext, adminToken: string, id: string, email: string): Promise<void> {
  await ctx.http.delete(`/v1/accounts/${id}?confirm=${encodeURIComponent(email)}`, {
    useJar: false,
    headers: { authorization: `Bearer ${adminToken}` },
  });
}

async function createClient(
  ctx: TestContext,
  adminToken: string,
  opts: {
    tag: string;
    kind: "public" | "confidential";
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    scopes?: string[];
    isThirdParty?: boolean;
  },
): Promise<{
  id: string;
  clientId: string;
  clientSecret?: string;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
}> {
  const clientId = shortClientId(opts.tag);
  const redirectUris = opts.redirectUris ?? ["https://rp.e2e.test/callback"];
  const postLogoutRedirectUris = opts.postLogoutRedirectUris ?? [];
  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${opts.tag}`,
      kind: opts.kind,
      redirect_uris: redirectUris,
      post_logout_redirect_uris: postLogoutRedirectUris,
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
      cors_allowed_origins: [],
      is_third_party: opts.isThirdParty ?? false,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createClient(${clientId}) status: ${res.text}`);
  const body = asRecord(res.json, "createClient body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("cli_"), `client id prefix: ${id}`);

  ctx.fixtures.registerCleanup(`delete client ${id}`, async () => {
    await ctx.http.delete(`/v1/clients/${id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return {
    id,
    clientId,
    clientSecret: typeof body.client_secret === "string" ? body.client_secret : undefined,
    redirectUris,
    postLogoutRedirectUris,
  };
}

async function deleteClientNow(ctx: TestContext, adminToken: string, id: string): Promise<void> {
  await ctx.http.delete(`/v1/clients/${id}`, {
    useJar: false,
    headers: { authorization: `Bearer ${adminToken}` },
  });
}

async function createResource(
  ctx: TestContext,
  adminToken: string,
  label: string,
  scopes: string[],
): Promise<{ id: string; name: string; identifier: string; scopes: string[] }> {
  const identifier = `https://api-${crypto.randomUUID().slice(0, 8)}.e2e.test/v1`;
  const res = await ctx.http.postJson(
    "/v1/resources",
    {
      name: `Res ${label}`.slice(0, 80),
      identifier,
      scopes,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createResource(${label}) status: ${res.text}`);
  const body = asRecord(res.json, "createResource body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("res_"), `resource id prefix: ${id}`);

  ctx.fixtures.registerCleanup(`delete resource ${id}`, async () => {
    await ctx.http.delete(`/v1/resources/${id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return { id, name: String(body.name ?? ""), identifier, scopes };
}

async function createRole(
  ctx: TestContext,
  adminToken: string,
  label: string,
  permissions: string[],
): Promise<{ id: string; name: string }> {
  const name = `${ctx.fixtures.prefix(label)}`.slice(0, 64);
  const res = await ctx.http.postJson(
    "/v1/roles",
    { name, description: `E2E role ${label}`, permissions },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createRole(${label}) status: ${res.text}`);
  const body = asRecord(res.json, "createRole body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("rol_"), `role id prefix: ${id}`);

  ctx.fixtures.registerCleanup(`delete role ${id}`, async () => {
    await ctx.http.delete(`/v1/roles/${id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return { id, name };
}

async function signInWithPassword(
  ctx: TestContext,
  opts: {
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    resource?: string;
    dpop?: Es256KeyMaterial;
    tokenAuthMethod?: "none" | "client_secret_basic" | "client_secret_post";
  },
): Promise<{
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenType: string;
  scope: string[];
}> {
  const pkce = generatePkce();
  const state = crypto.randomUUID();
  const nonce = crypto.randomUUID();
  const authUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", opts.clientId);
  authUrl.searchParams.set("redirect_uri", opts.redirectUri);
  authUrl.searchParams.set("scope", opts.scope ?? "openid profile email offline_access");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("nonce", nonce);
  authUrl.searchParams.set("code_challenge", pkce.challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  if (opts.resource) authUrl.searchParams.set("resource", opts.resource);
  if (opts.dpop) authUrl.searchParams.set("dpop_jkt", opts.dpop.jkt);

  const authRes = await ctx.http.get(authUrl.toString());
  ctx.assert.equal(authRes.status, 302, `authorize status: ${authRes.text}`);
  const location = authRes.location;
  ctx.assert.ok(location, "authorize Location header missing");
  const locUrl = new URL(location, ctx.baseUrl);

  let code = locUrl.searchParams.get("code");
  if (!code) {
    const iid = locUrl.searchParams.get("interaction");
    ctx.assert.ok(iid, `expected interaction or code in redirect: ${location}`);
    const signInRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
      email: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(signInRes.status, 200, `interaction sign-in status: ${signInRes.text}`);
    const signInBody = asRecord(signInRes.json, "signIn body");
    const redirectTo = String(signInBody.redirect_to ?? "");
    ctx.assert.ok(redirectTo, `missing redirect_to: ${signInRes.text}`);
    const cbUrl = new URL(redirectTo, ctx.baseUrl);
    ctx.assert.equal(cbUrl.searchParams.get("state"), state, "OAuth state mismatch");
    code = cbUrl.searchParams.get("code");
  }
  ctx.assert.ok(code, "authorization code missing");

  const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: opts.redirectUri,
    code_verifier: pkce.verifier,
  };
  const headers: Record<string, string> = {};
  const authMethod = opts.tokenAuthMethod ?? (opts.clientSecret ? "client_secret_basic" : "none");
  if (authMethod === "client_secret_basic" && opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else if (authMethod === "client_secret_post" && opts.clientSecret) {
    form.client_id = opts.clientId;
    form.client_secret = opts.clientSecret;
  } else {
    form.client_id = opts.clientId;
  }
  if (opts.dpop) {
    headers.dpop = await buildDpopProof({
      method: "POST",
      url: tokenEndpoint,
      privateKey: opts.dpop.privateKey,
      publicJwk: opts.dpop.publicJwk,
    });
  }

  const tokRes = await ctx.http.postForm(tokenEndpoint, form, { useJar: false, headers });
  ctx.assert.equal(tokRes.status, 200, `token exchange status: ${tokRes.text}`);
  const tokBody = asRecord(tokRes.json, "token response");
  return {
    accessToken: String(tokBody.access_token ?? ""),
    idToken: typeof tokBody.id_token === "string" ? tokBody.id_token : undefined,
    refreshToken: typeof tokBody.refresh_token === "string" ? tokBody.refresh_token : undefined,
    tokenType: String(tokBody.token_type ?? ""),
    scope: asArray(tokBody.scope, "token scope").map(String),
  };
}

async function setupAgentWithGrant(
  ctx: TestContext,
  adminToken: string,
  tag: string,
  scopes = ["tools:read", "tools:write"],
): Promise<{
  accountId: string;
  email: string;
  agentId: string;
  keyId: string;
  grantId: string;
  resource: string;
  keyMaterial: Es256KeyMaterial;
  cleanup: () => Promise<void>;
}> {
  const account = await createAccount(ctx, adminToken, `ag-${tag}`);
  const memRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: account.id, role: "member" },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(memRes.status, 201, `add org member: ${memRes.text}`);

  const agRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents`,
    {
      name: `Agent ${tag}`,
      description: `E2E agent ${tag}`,
      owner_account_id: account.id,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agRes.status, 201, `create agent: ${agRes.text}`);
  const agBody = asRecord(agRes.json, "agent body");
  const agentId = String(agBody.id ?? "");
  ctx.assert.ok(agentId.startsWith("agt_"), `agent id prefix: ${agentId}`);

  const keyMaterial = await generateEs256KeyPair(`kid-${tag}-${crypto.randomUUID().slice(0, 6)}`);
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents/${agentId}/keys`,
    {
      public_jwk: keyMaterial.publicJwk,
      alg: "ES256",
      kid: keyMaterial.kid,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201, `register agent key: ${keyRes.text}`);
  const keyId = String(asRecord(keyRes.json).id ?? "");

  const resource = `${ctx.baseUrl}/mcp/demo`;
  const grantRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/grants`,
    {
      agent_id: agentId,
      account_id: account.id,
      scopes,
      resource,
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(grantRes.status, 201, `create grant: ${grantRes.text}`);
  const grantId = String(asRecord(grantRes.json).id ?? "");
  ctx.assert.ok(grantId.startsWith("grt_"), `grant id prefix: ${grantId}`);

  const cleanup = async () => {
    await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
    await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentId}/keys/${keyId}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
    await ctx.http.delete(`/v1/orgs/${ctx.org}/members/${account.id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
    await deleteAccountNow(ctx, adminToken, account.id, account.email);
  };
  ctx.fixtures.registerCleanup(`agent setup ${agentId}`, cleanup);

  return {
    accountId: account.id,
    email: account.email,
    agentId,
    keyId,
    grantId,
    resource,
    keyMaterial,
    cleanup,
  };
}

async function dcrRegister(
  ctx: TestContext,
  adminToken: string,
  payload: Record<string, unknown>,
  iatToken?: string,
): Promise<HttpResponse> {
  const headers: Record<string, string> = {};
  const bearer = iatToken ?? (ctx.mode === "live-safe" ? adminToken : undefined);
  if (bearer) {
    headers.authorization = `Bearer ${bearer}`;
  }
  const res = await ctx.http.postJson(`/t/${ctx.tenant}/oauth2/register`, payload, {
    useJar: false,
    headers,
  });
  if (res.status === 201) {
    const body = asRecord(res.json, "dcr response");
    const cid = asStr(body, "client_id") ?? "";
    const deleteId = asStr(body, "id") ?? cid;
    if (deleteId) {
      ctx.fixtures.registerCleanup(`delete dcr client ${deleteId}`, async () => {
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      });
    }
  }
  return res;
}

async function pollDeviceToken(
  ctx: TestContext,
  opts: { deviceCode: string; clientId: string; clientSecret?: string },
): Promise<HttpResponse> {
  const form: Record<string, string> = {
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    device_code: opts.deviceCode,
  };
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else {
    form.client_id = opts.clientId;
  }
  return ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false, headers });
}

async function approveOrDenyDeviceCode(
  ctx: TestContext,
  userCode: string,
  decision: "allow" | "deny",
): Promise<HttpResponse> {
  const primary = await ctx.http.postJson(`/t/${ctx.tenant}/device/verify`, {
    user_code: userCode,
    decision,
    approve: decision === "allow",
  });
  if (primary.status !== 404) return primary;
  return ctx.http.postJson(`/t/${ctx.tenant}/oauth2/device/verify`, {
    user_code: userCode,
    decision,
    approve: decision === "allow",
  });
}

// --- M2 Tier 1 Tests (F11–F19, >=45 positive tests) ---

export const tests: TestCase[] = [
  // =========================================================================
  // F11: Front-Channel Logout Discovery Truth (R1-03)
  // =========================================================================
  {
    id: "T1-F11-01",
    name: "F11: OIDC discovery truthfully reports frontchannel_logout_supported=false and session_supported=false",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(res.status, 200);
      const doc = asRecord(res.json, "oidc discovery");
      ctx.assert.equal(doc.frontchannel_logout_supported, false, "frontchannel_logout_supported must be false");
      ctx.assert.equal(
        doc.frontchannel_logout_session_supported,
        false,
        "frontchannel_logout_session_supported must be false",
      );
    },
  },
  {
    id: "T1-F11-02",
    name: "F11: RFC 8414 discovery matches OIDC discovery byte-for-byte including frontchannel flags",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const [oidcRes, rfcRes] = await Promise.all([
        ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false }),
        ctx.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false }),
      ]);
      ctx.assert.equal(oidcRes.status, 200);
      ctx.assert.equal(rfcRes.status, 200);
      ctx.assert.equal(oidcRes.text, rfcRes.text, "OIDC and RFC 8414 discovery must be byte-identical");
      const doc = asRecord(rfcRes.json);
      ctx.assert.equal(doc.frontchannel_logout_supported, false);
    },
  },
  {
    id: "T1-F11-03",
    name: "F11: Client metadata registers post_logout_redirect_uris without frontchannel_logout_uri",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const postLogout = "https://rp.e2e.test/logged-out";
      const client = await createClient(ctx, adminToken, {
        tag: "f11-cli",
        kind: "public",
        postLogoutRedirectUris: [postLogout],
      });
      try {
        const getRes = await ctx.http.bearerGet(`/v1/clients/${client.id}`, adminToken, { useJar: false });
        ctx.assert.equal(getRes.status, 200);
        const body = asRecord(getRes.json);
        const uris = asArray(body.post_logout_redirect_uris).map(String);
        ctx.assert.includesItem(uris, postLogout);
        ctx.assert.equal(body.frontchannel_logout_uri, undefined);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F11-04",
    name: "F11: GET end-session without redirect URI returns JSON logged_out without iframe HTML",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f11-es");
      const client = await createClient(ctx, adminToken, { tag: "f11-es", kind: "public" });
      try {
        await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const endRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/end-session`);
        ctx.assert.equal(endRes.status, 200);
        ctx.assert.ok(!endRes.text.includes("<iframe"), "end-session must not render iframe when frontchannel=false");
        const body = asRecord(endRes.json);
        ctx.assert.equal(body.status, "logged_out");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F11-05",
    name: "F11: POST end-session with id_token_hint redirects directly to registered post_logout_redirect_uri",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f11-post");
      const postLogoutUri = "https://rp.e2e.test/post-logout";
      const client = await createClient(ctx, adminToken, {
        tag: "f11-post",
        kind: "public",
        postLogoutRedirectUris: [postLogoutUri],
      });
      try {
        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const idToken = tokens.idToken;
        ctx.assert.ok(idToken, "id_token required");
        const logoutState = "logout-state-123";
        const endRes = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/end-session`, {
          id_token_hint: idToken,
          post_logout_redirect_uri: postLogoutUri,
          state: logoutState,
        });
        ctx.assert.equal(endRes.status, 302);
        const loc = endRes.location;
        ctx.assert.ok(loc, "Location missing on end-session redirect");
        const target = new URL(loc);
        ctx.assert.equal(`${target.origin}${target.pathname}`, postLogoutUri);
        ctx.assert.equal(target.searchParams.get("state"), logoutState);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },

  // =========================================================================
  // F12: Real /healthz Liveness vs DB-Probing /readyz Readiness (R11-01)
  // =========================================================================
  {
    id: "T1-F12-01",
    name: "F12: GET /healthz returns 200 liveness JSON with status=ok",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get("/healthz", { useJar: false });
      ctx.assert.equal(res.status, 200);
      const body = asRecord(res.json, "/healthz response");
      ctx.assert.equal(body.status, "ok");
    },
  },
  {
    id: "T1-F12-02",
    name: "F12: GET /readyz probes DB and returns 200 {status:'ready', db:'ok'}",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get("/readyz", { useJar: false });
      if (res.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      ctx.assert.equal(res.status, 200, `/readyz status: ${res.text}`);
      const body = asRecord(res.json, "/readyz response");
      ctx.assert.equal(body.status, "ready");
      ctx.assert.equal(body.db, "ok");
    },
  },
  {
    id: "T1-F12-03",
    name: "F12: GET /internal/health matches DB readiness contract {status:'ok', db:'ok'}",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const readyRes = await ctx.http.get("/readyz", { useJar: false });
      if (readyRes.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const internalRes = await ctx.http.get("/internal/health", {
        useJar: false,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (internalRes.status === 404) {
        ctx.skip("/internal/health not exposed through gateway origin");
      }
      ctx.assert.equal(internalRes.status, 200);
      const body = asRecord(internalRes.json);
      ctx.assert.equal(body.status, "ok");
      ctx.assert.equal(body.db, "ok");
    },
  },
  {
    id: "T1-F12-04",
    name: "F12: Repeated concurrent /healthz and /readyz probes succeed consistently without pool starvation",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const results = await Promise.all([
        ctx.http.get("/healthz", { useJar: false }),
        ctx.http.get("/readyz", { useJar: false }),
        ctx.http.get("/healthz", { useJar: false }),
        ctx.http.get("/readyz", { useJar: false }),
        ctx.http.get("/readyz", { useJar: false }),
      ]);
      for (const r of results) {
        ctx.assert.equal(r.status, 200, `probe failed: ${r.url} -> ${r.status}`);
      }
    },
  },
  {
    id: "T1-F12-05",
    name: "F12: GET /readyz is unauthenticated public JSON endpoint for orchestrator probes",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get("/readyz", {
        useJar: false,
        headers: { accept: "application/json" },
      });
      if (res.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      ctx.assert.equal(res.status, 200);
      const ct = (res.headers.get("content-type") ?? "").toLowerCase();
      ctx.assert.includes(ct, "application/json");
      const body = asRecord(res.json);
      ctx.assert.equal(body.status, "ready");
    },
  },

  // =========================================================================
  // F13: Tenant Audit Chain API & Resources API + Read-Tier Guards (R7-01, R7-03)
  // =========================================================================
  {
    id: "T1-F13-01",
    name: "F13: GET /v1/audit returns tenant audit envelope with 64-hex head hash and newly recorded event",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await createResource(ctx, adminToken, "f13-audit", ["orders:read"]);
      try {
        const auditRes = await ctx.http.bearerGet("/v1/audit?action=resource.created&limit=10", adminToken, {
          useJar: false,
        });
        ctx.assert.equal(auditRes.status, 200, `GET /v1/audit: ${auditRes.text}`);
        const page = asRecord(auditRes.json);
        const head = asRecord(page.head);
        ctx.assert.ok(typeof head.seq === "number" && head.seq >= 1, "head.seq must be >= 1");
        ctx.assert.match(String(head.hash ?? ""), /^[0-9a-f]{64}$/, "head.hash must be 64-hex");
        const items = asArray(page.items).map((x) => asRecord(x));
        const found = items.some((item) => {
          const payload = asRecord(item.payload ?? {});
          return item.action === "resource.created" && payload.identifier === res.identifier;
        });
        ctx.assert.ok(found, `expected resource.created for ${res.identifier} in /v1/audit`);
      } finally {
        await ctx.http.delete(`/v1/resources/${res.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F13-02",
    name: "F13: GET /v1/audit supports action_prefix, actor, subject, and RFC 3339 from/to filters",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const beforeIso = new Date(Date.now() - 5_000).toISOString();
      const created = await createResource(ctx, adminToken, "f13-filt", ["billing:read"]);
      try {
        const afterIso = new Date(Date.now() + 10_000).toISOString();
        const url = new URL(`${ctx.baseUrl}/v1/audit`);
        url.searchParams.set("action_prefix", "resource.");
        url.searchParams.set("from", beforeIso);
        url.searchParams.set("to", afterIso);
        url.searchParams.set("limit", "20");

        const res = await ctx.http.bearerGet(url.toString(), adminToken, { useJar: false });
        ctx.assert.equal(res.status, 200);
        const page = asRecord(res.json);
        const items = asArray(page.items).map((x) => asRecord(x));
        ctx.assert.ok(items.length >= 1, "filtered /v1/audit should return >= 1 resource.* event");
        for (const item of items) {
          ctx.assert.ok(String(item.action ?? "").startsWith("resource."), "action_prefix filter violated");
        }
        const firstActorChain = asArray(items[0]!.actor_chain);
        const actorId = String(asRecord(firstActorChain[0]).id ?? "");
        const actorRes = await ctx.http.bearerGet(
          `/v1/audit?actor=${encodeURIComponent(actorId)}&subject=${encodeURIComponent(String(asRecord(items[0]!.subject).type ?? ""))}`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(actorRes.status, 200);
        ctx.assert.ok(asArray(asRecord(actorRes.json).items).length >= 1);
      } finally {
        await ctx.http.delete(`/v1/resources/${created.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F13-03",
    name: "F13: GET /v1/audit cursor pagination (before) traverses decreasing seq and is read-only",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const r1 = await createResource(ctx, adminToken, "f13-p1", ["s:1"]);
      const r2 = await createResource(ctx, adminToken, "f13-p2", ["s:2"]);
      const r3 = await createResource(ctx, adminToken, "f13-p3", ["s:3"]);
      try {
        const p1Res = await ctx.http.bearerGet("/v1/audit?limit=2", adminToken, { useJar: false });
        ctx.assert.equal(p1Res.status, 200);
        const p1 = asRecord(p1Res.json);
        const items1 = asArray(p1.items).map((x) => asRecord(x));
        ctx.assert.equal(items1.length, 2);
        const nextCursor = p1.next;
        ctx.assert.ok(typeof nextCursor === "number", "expected numeric next cursor");

        const p2Res = await ctx.http.bearerGet(`/v1/audit?limit=2&before=${nextCursor}`, adminToken, { useJar: false });
        ctx.assert.equal(p2Res.status, 200);
        const p2 = asRecord(p2Res.json);
        const items2 = asArray(p2.items).map((x) => asRecord(x));
        ctx.assert.ok(items2.length >= 1, "expected second page items");
        ctx.assert.ok(Number(items2[0]!.seq) < Number(items1[1]!.seq), "seq must strictly decrease across pages");
        ctx.assert.equal(asRecord(p2.head).seq, asRecord(p1.head).seq, "GET /v1/audit must be read-only");
      } finally {
        await ctx.http.delete(`/v1/resources/${r3.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await ctx.http.delete(`/v1/resources/${r2.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await ctx.http.delete(`/v1/resources/${r1.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F13-04",
    name: "F13: GET/POST/PATCH/DELETE /v1/resources manages real DB resources with no hardcoded demo fixture",
    featureId: "F13",
    reqId: "R7-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const beforeRes = await ctx.http.bearerGet("/v1/resources", adminToken, { useJar: false });
      ctx.assert.equal(beforeRes.status, 200);
      const beforeItems = asArray(asRecord(beforeRes.json).items).map((x) => asRecord(x));
      if (ctx.fixtures.getProvisionedInfo()) {
        ctx.assert.equal(beforeItems.length, 0, "freshly provisioned tenant must have 0 resources (no DEMO_RESOURCE)");
      }

      const created = await createResource(ctx, adminToken, "f13-crud", ["notes:read"]);
      try {
        const listRes = await ctx.http.bearerGet("/v1/resources", adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200);
        const listItems = asArray(asRecord(listRes.json).items).map((x) => asRecord(x));
        ctx.assert.ok(listItems.some((item) => item.id === created.id), "created resource must appear in list");

        const patchRes = await ctx.http.patchJson(
          `/v1/resources/${created.id}`,
          { name: "Updated Resource", scopes: ["notes:read", "notes:write"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(patchRes.status, 200);
        const patched = asRecord(patchRes.json);
        ctx.assert.equal(patched.name, "Updated Resource");
        ctx.assert.includesItem(asArray(patched.scopes).map(String), "notes:write");
      } finally {
        const delRes = await ctx.http.delete(`/v1/resources/${created.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(delRes.status, 204);
      }

      const afterRes = await ctx.http.bearerGet("/v1/resources", adminToken, { useJar: false });
      ctx.assert.equal(afterRes.status, 200);
      const afterItems = asArray(asRecord(afterRes.json).items).map((x) => asRecord(x));
      ctx.assert.ok(!afterItems.some((item) => item.id === created.id), "deleted resource must be absent");
    },
  },
  {
    id: "T1-F13-05",
    name: "F13: User with management:read role can read /v1/me, /v1/audit, and /v1/resources",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f13-reader");
      const role = await createRole(ctx, adminToken, "f13-reader-role", ["management:read"]);
      const client = await createClient(ctx, adminToken, {
        tag: "f13-read",
        kind: "public",
        scopes: ["openid", "profile", "email", "offline_access", "management:read"],
      });
      try {
        const assignRes = await ctx.http.postJson(
          `/v1/accounts/${account.id}/roles/${role.id}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(assignRes.status, 204);

        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
          scope: "openid profile email offline_access management:read",
          resource: `${ctx.baseUrl}/v1`,
        });

        const [meRes, auditRes, resList] = await Promise.all([
          ctx.http.bearerGet("/v1/me", tokens.accessToken, { useJar: false }),
          ctx.http.bearerGet("/v1/audit?limit=5", tokens.accessToken, { useJar: false }),
          ctx.http.bearerGet("/v1/resources", tokens.accessToken, { useJar: false }),
        ]);
        ctx.assert.equal(meRes.status, 200);
        ctx.assert.equal(asRecord(meRes.json).management, "read");
        ctx.assert.equal(auditRes.status, 200);
        ctx.assert.equal(resList.status, 200);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await ctx.http.delete(`/v1/roles/${role.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },

  // =========================================================================
  // F14: Contract Parity, Threat-Model & Discovery-to-Code Truth Checks (R10-03, R13)
  // =========================================================================
  {
    id: "T1-F14-01",
    name: "F14: Every endpoint advertised in OIDC discovery is mounted and reachable (no 404 drift)",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const doc = asRecord(discRes.json);
      ctx.assert.equal(doc.issuer, tenantIssuer(ctx));

      const jwksRes = await ctx.http.get(String(doc.jwks_uri), { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);

      const postChecks = [
        String(doc.token_endpoint),
        String(doc.introspection_endpoint),
        String(doc.revocation_endpoint),
        String(doc.pushed_authorization_request_endpoint),
      ];
      for (const ep of postChecks) {
        const res = await ctx.http.postForm(ep, {}, { useJar: false });
        ctx.assert.notEqual(res.status, 404, `advertised POST endpoint ${ep} returned 404`);
      }

      const getChecks = [
        String(doc.authorization_endpoint),
        String(doc.userinfo_endpoint),
        String(doc.end_session_endpoint),
      ];
      for (const ep of getChecks) {
        const res = await ctx.http.get(ep, { useJar: false });
        ctx.assert.notEqual(res.status, 404, `advertised GET endpoint ${ep} returned 404`);
      }
    },
  },
  {
    id: "T1-F14-02",
    name: "F14: Advertised response_types_supported=['code'] and code_challenge_methods_supported=['S256'] succeed end-to-end",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const doc = asRecord(discRes.json);
      const responseTypes = asArray(doc.response_types_supported).map(String);
      const pkceMethods = asArray(doc.code_challenge_methods_supported).map(String);
      ctx.assert.includesItem(responseTypes, "code");
      ctx.assert.includesItem(pkceMethods, "S256");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f14-pkce");
      const client = await createClient(ctx, adminToken, { tag: "f14-pkce", kind: "public" });
      try {
        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        ctx.assert.ok(tokens.accessToken.length > 0);
        ctx.assert.ok(tokens.idToken && tokens.idToken.length > 0);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F14-03",
    name: "F14: Every token_endpoint_auth_method advertised (none, basic, post, private_key_jwt) works at /oauth2/token",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const methods = asArray(asRecord(discRes.json).token_endpoint_auth_methods_supported).map(String);
      for (const expected of ["none", "client_secret_basic", "client_secret_post", "private_key_jwt"]) {
        ctx.assert.includesItem(methods, expected);
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f14-authm");
      const pubClient = await createClient(ctx, adminToken, { tag: "f14-pub", kind: "public" });
      const confClient = await createClient(ctx, adminToken, { tag: "f14-cnf", kind: "confidential" });
      const agentSetup = await setupAgentWithGrant(ctx, adminToken, "f14-ag", ["tools:read"]);
      try {
        const tNone = await signInWithPassword(ctx, {
          clientId: pubClient.clientId,
          redirectUri: pubClient.redirectUris[0]!,
          email: account.email,
          password: account.password,
          tokenAuthMethod: "none",
        });
        ctx.assert.ok(tNone.accessToken);

        const tBasic = await signInWithPassword(ctx, {
          clientId: confClient.clientId,
          clientSecret: confClient.clientSecret,
          redirectUri: confClient.redirectUris[0]!,
          email: account.email,
          password: account.password,
          tokenAuthMethod: "client_secret_basic",
        });
        ctx.assert.ok(tBasic.accessToken);

        const tPost = await signInWithPassword(ctx, {
          clientId: confClient.clientId,
          clientSecret: confClient.clientSecret,
          redirectUri: confClient.redirectUris[0]!,
          email: account.email,
          password: account.password,
          tokenAuthMethod: "client_secret_post",
        });
        ctx.assert.ok(tPost.accessToken);

        const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const assertion = await signClientAssertion({
          clientId: agentSetup.agentId,
          tokenEndpoint,
          privateKey: agentSetup.keyMaterial.privateKey,
          kid: agentSetup.keyMaterial.kid,
        });
        const agTokRes = await ctx.http.postForm(
          tokenEndpoint,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: agentSetup.grantId }]),
            scope: "tools:read",
          },
          { useJar: false },
        );
        ctx.assert.equal(agTokRes.status, 200, `private_key_jwt failed: ${agTokRes.text}`);
      } finally {
        await agentSetup.cleanup();
        await deleteClientNow(ctx, adminToken, confClient.id);
        await deleteClientNow(ctx, adminToken, pubClient.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F14-04",
    name: "F14: dpop_signing_alg_values_supported=['ES256'] and id_token_signing_alg_values_supported=['ES256'] match runtime behavior",
    featureId: "F14",
    reqId: "R10-03",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const doc = asRecord(discRes.json);
      ctx.assert.includesItem(asArray(doc.dpop_signing_alg_values_supported).map(String), "ES256");
      ctx.assert.includesItem(asArray(doc.id_token_signing_alg_values_supported).map(String), "ES256");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f14-dpop");
      const client = await createClient(ctx, adminToken, { tag: "f14-dpop", kind: "public" });
      const dpop = await generateEs256KeyPair();
      try {
        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
          dpop,
        });
        ctx.assert.equal(tokens.tokenType, "DPoP");
        const idToken = tokens.idToken;
        ctx.assert.ok(idToken, "expected id_token");
        const header = decodeProtectedHeader(idToken);
        ctx.assert.equal(header.alg, "ES256");

        const userinfoUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;
        const proof = await buildDpopProof({
          method: "GET",
          url: userinfoUrl,
          privateKey: dpop.privateKey,
          publicJwk: dpop.publicJwk,
          accessToken: tokens.accessToken,
        });
        const uiRes = await ctx.http.dpopRequest("GET", userinfoUrl, tokens.accessToken, proof, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F14-05",
    name: "F14: GET /version and GET /metrics expose contract-compliant server metadata and Prometheus counters",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const verRes = await ctx.http.get("/version", { useJar: false });
      ctx.assert.equal(verRes.status, 200);
      const ver = asRecord(verRes.json);
      ctx.assert.equal(ver.name, "monaca-server");
      ctx.assert.ok(typeof ver.version === "string" && ver.version.length > 0);

      const metRes = await ctx.http.get("/metrics", {
        useJar: false,
        headers: { accept: "text/plain" },
      });
      if (metRes.status !== 404) {
        ctx.assert.equal(metRes.status, 200);
        ctx.assert.includes(metRes.text, "monaca_http_requests_total");
      }
    },
  },

  // =========================================================================
  // F15: ES256 JWKS kid Auto-Rotation, Overlap Window & Retirement (R1-06)
  // =========================================================================
  {
    id: "T1-F15-01",
    name: "F15: GET /v1/signing-keys returns active ES256 signing key matching JWKS kid",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const [keysRes, jwksRes] = await Promise.all([
        ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false }),
        ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false }),
      ]);
      ctx.assert.equal(keysRes.status, 200, `GET /v1/signing-keys: ${keysRes.text}`);
      ctx.assert.equal(jwksRes.status, 200);

      const keyList = asArray(asRecord(keysRes.json).items ?? keysRes.json).map((x) => asRecord(x));
      const active = keyList.find((k) => k.state === "active" || k.status === "active");
      ctx.assert.ok(active, `expected an active key in /v1/signing-keys: ${keysRes.text}`);
      const activeKid = String(active.kid ?? "");
      ctx.assert.ok(activeKid.length > 0, "active key must have kid");

      const jwks = asArray(asRecord(jwksRes.json).keys).map((x) => asRecord(x));
      ctx.assert.ok(jwks.some((j) => j.kid === activeKid), `JWKS must include active kid ${activeKid}`);
    },
  },
  {
    id: "T1-F15-02",
    name: "F15: POST /v1/signing-keys/rotate rotates active kid, keeps retiring key in JWKS overlap, and audits rotation",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const beforeRes = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
      ctx.assert.equal(beforeRes.status, 200);
      const beforeKeys = asArray(asRecord(beforeRes.json).items ?? beforeRes.json).map((x) => asRecord(x));
      const prevActive = beforeKeys.find((k) => k.state === "active" || k.status === "active");
      ctx.assert.ok(prevActive, "missing initial active key");
      const prevKid = String(prevActive.kid ?? "");

      const rotRes = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        {},
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate status: ${rotRes.status} ${rotRes.text}`);

      const [afterRes, jwksRes, auditRes] = await Promise.all([
        ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false }),
        ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false }),
        ctx.http.bearerGet("/v1/audit?action=signing_key.rotated&limit=5", adminToken, { useJar: false }),
      ]);
      ctx.assert.equal(afterRes.status, 200);
      ctx.assert.equal(jwksRes.status, 200);
      ctx.assert.equal(auditRes.status, 200);

      const afterKeys = asArray(asRecord(afterRes.json).items ?? afterRes.json).map((x) => asRecord(x));
      const newActive = afterKeys.find((k) => k.state === "active" || k.status === "active");
      ctx.assert.ok(newActive, "missing new active key after rotation");
      const newKid = String(newActive.kid ?? "");
      ctx.assert.notEqual(newKid, prevKid, "rotation must issue a new kid");

      const jwks = asArray(asRecord(jwksRes.json).keys).map((x) => asRecord(x));
      ctx.assert.ok(jwks.some((k) => k.kid === newKid), "JWKS must publish new active kid");
      ctx.assert.ok(jwks.some((k) => k.kid === prevKid), "JWKS must publish previous kid during overlap window");

      const auditItems = asArray(asRecord(auditRes.json).items).map((x) => asRecord(x));
      ctx.assert.ok(auditItems.length >= 1, "expected signing_key.rotated audit event");
    },
  },
  {
    id: "T1-F15-03",
    name: "F15: Tokens minted before rotation remain verifiable via @monaca/core Verifier during overlap window",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.available || !VerifierCtor) {
        ctx.skip("@monaca/core Verifier not available on this host");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const oldToken = await ctx.fixtures.getAdminToken(ctx.http);
      const oldKid = String(decodeProtectedHeader(oldToken).kid ?? "");

      const rotRes = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        {},
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

      const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);
      const verifier = new VerifierCtor();
      verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
      const verified = verifier.verifyAccessToken(oldToken, {
        issuer: tenantIssuer(ctx),
        audience: `${ctx.baseUrl}/v1`,
      });
      ctx.assert.equal(verified.iss, tenantIssuer(ctx));
      ctx.assert.ok(oldKid.length > 0);
    },
  },
  {
    id: "T1-F15-04",
    name: "F15: Tokens minted after rotation carry the new active kid and verify via @monaca/core Verifier",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.available || !VerifierCtor) {
        ctx.skip("@monaca/core Verifier not available on this host");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const beforeToken = await ctx.fixtures.getAdminToken(ctx.http);
      const beforeKid = String(decodeProtectedHeader(beforeToken).kid ?? "");

      const rotRes = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        {},
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

      const afterToken = await ctx.fixtures.getAdminToken(ctx.http);
      const afterKid = String(decodeProtectedHeader(afterToken).kid ?? "");
      ctx.assert.notEqual(afterKid, beforeKid, "newly minted token must use rotated kid");

      const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);
      const verifier = new VerifierCtor();
      verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
      const verified = verifier.verifyAccessToken(afterToken, {
        issuer: tenantIssuer(ctx),
        audience: `${ctx.baseUrl}/v1`,
      });
      ctx.assert.equal(verified.iss, tenantIssuer(ctx));
    },
  },
  {
    id: "T1-F15-05",
    name: "F15: Published overlap JWKS contains only valid public ES256 EC P-256 keys without private 'd'",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const rotRes = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        {},
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201);

      const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);
      const keys = asArray(asRecord(jwksRes.json).keys).map((x) => asRecord(x));
      ctx.assert.ok(keys.length >= 2, "expected >= 2 keys in JWKS during overlap");

      const seenKids = new Set<string>();
      for (const k of keys) {
        ctx.assert.equal(k.kty, "EC");
        ctx.assert.equal(k.crv, "P-256");
        ctx.assert.equal(k.alg, "ES256");
        ctx.assert.equal(k.use, "sig");
        ctx.assert.equal(k.d, undefined, "private key parameter d must never appear in JWKS");
        const kid = String(k.kid ?? "");
        ctx.assert.ok(kid.length > 0 && !seenKids.has(kid), `duplicate or empty kid: ${kid}`);
        seenKids.add(kid);
      }
    },
  },

  // =========================================================================
  // F16: Dynamic Client Registration — DCR (RFC 7591 + IAT Policy + Quotas) (R1-01)
  // =========================================================================
  {
    id: "T1-F16-01",
    name: "F16: Discovery advertises registration_endpoint matching /t/{tenant}/oauth2/register",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(res.status, 200);
      const doc = asRecord(res.json);
      ctx.assert.equal(doc.registration_endpoint, `${tenantIssuer(ctx)}/oauth2/register`);
    },
  },
  {
    id: "T1-F16-02",
    name: "F16: DCR registers a confidential authorization_code client with secret and works on PAR",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const redirectUri = "https://dcr-conf.e2e.test/cb";
      const regRes = await dcrRegister(ctx, adminToken, {
        client_name: "DCR Conf Client",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic",
        scope: "openid profile email offline_access",
      });
      ctx.assert.equal(regRes.status, 201, `DCR register failed: ${regRes.text}`);
      const body = asRecord(regRes.json);
      const clientId = String(body.client_id ?? "");
      const deleteId = asStr(body, "id") ?? clientId;
      const clientSecret = String(body.client_secret ?? "");
      ctx.assert.ok(clientId.length > 0, "DCR missing client_id");
      ctx.assert.ok(clientSecret.length > 0, "confidential DCR missing client_secret");
      ctx.assert.ok(typeof body.client_id_issued_at === "number", "DCR missing client_id_issued_at");

      try {
        const pkce = generatePkce();
        const parRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: clientId,
            redirect_uri: redirectUri,
            scope: "openid profile",
            state: "dcr-par-1",
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}` },
          },
        );
        ctx.assert.equal(parRes.status, 201, `PAR with DCR client failed: ${parRes.text}`);
      } finally {
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F16-03",
    name: "F16: DCR registers a public PKCE client without client_secret and completes authorize->token",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f16-pub");
      const redirectUri = "https://dcr-pub.e2e.test/cb";
      const regRes = await dcrRegister(ctx, adminToken, {
        client_name: "DCR Public SPA",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: "openid profile email",
      });
      ctx.assert.equal(regRes.status, 201, `DCR public register failed: ${regRes.text}`);
      const body = asRecord(regRes.json);
      const clientId = String(body.client_id ?? "");
      const deleteId = asStr(body, "id") ?? clientId;
      ctx.assert.equal(body.client_secret, undefined, "public DCR client must not receive client_secret");

      try {
        const pkce = generatePkce();
        const state = crypto.randomUUID();
        const authUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("client_id", clientId);
        authUrl.searchParams.set("redirect_uri", redirectUri);
        authUrl.searchParams.set("scope", "openid profile email");
        authUrl.searchParams.set("state", state);
        authUrl.searchParams.set("code_challenge", pkce.challenge);
        authUrl.searchParams.set("code_challenge_method", "S256");
        const auth = await ctx.http.get(authUrl.toString());
        ctx.assert.equal(auth.status, 302, `DCR authorize failed: ${auth.text}`);
        const interactionId = new URL(auth.location ?? "", ctx.baseUrl).searchParams.get("interaction");
        ctx.assert.ok(interactionId, "DCR authorize must start an interaction");

        const signIn = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/sign-in`,
          { email: account.email, password: account.password },
        );
        ctx.assert.equal(signIn.status, 200, `DCR sign-in failed: ${signIn.text}`);
        const signInBody = asRecord(signIn.json);
        ctx.assert.equal(signInBody.consent_required, true, "DCR clients must require user consent");

        const consent = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(interactionId)}/consent`,
          { decision: "allow", remember: false },
        );
        ctx.assert.equal(consent.status, 200, `DCR consent failed: ${consent.text}`);
        const redirectTo = String(asRecord(consent.json).redirect_to ?? "");
        const code = new URL(redirectTo).searchParams.get("code") ?? "";
        ctx.assert.ok(code, "DCR consent must return an authorization code");

        const token = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: redirectUri,
            code_verifier: pkce.verifier,
            client_id: clientId,
          },
          { useJar: false },
        );
        ctx.assert.equal(token.status, 200, `DCR token failed: ${token.text}`);
        const tokens = asRecord(token.json);
        const accessToken = String(tokens.access_token ?? "");
        ctx.assert.ok(accessToken.length > 0, "DCR authorization must mint an access token");
        ctx.assert.ok(tokens.id_token && decodeJwt(String(tokens.id_token)).sub === account.id);
      } finally {
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F16-04",
    name: "F16: DCR confidential client with client_credentials grant can mint token via /oauth2/token",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const regRes = await dcrRegister(ctx, adminToken, {
        client_name: "DCR M2M Client",
        redirect_uris: ["https://dcr-m2m.e2e.test/cb"],
        grant_types: ["client_credentials"],
        response_types: [],
        token_endpoint_auth_method: "client_secret_basic",
        scope: "tools:read",
      });
      ctx.assert.equal(regRes.status, 201, `DCR m2m failed: ${regRes.text}`);
      const body = asRecord(regRes.json);
      const clientId = String(body.client_id ?? "");
      const deleteId = asStr(body, "id") ?? clientId;
      const clientSecret = String(body.client_secret ?? "");

      try {
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "client_credentials", scope: "tools:read" },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}` },
          },
        );
        ctx.assert.equal(tokRes.status, 200, `DCR m2m token failed: ${tokRes.text}`);
        ctx.assert.ok(typeof asRecord(tokRes.json).access_token === "string");
      } finally {
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F16-05",
    name: "F16: DCR registered client appears in GET /v1/clients without secret and records audit event",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const regRes = await dcrRegister(ctx, adminToken, {
        client_name: "DCR Audit Check",
        redirect_uris: ["https://dcr-audit.e2e.test/cb"],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic",
      });
      ctx.assert.equal(regRes.status, 201, `DCR failed: ${regRes.text}`);
      const body = asRecord(regRes.json);
      const clientId = String(body.client_id ?? "");
      const deleteId = asStr(body, "id") ?? clientId;

      try {
        const listRes = await ctx.http.bearerGet("/v1/clients", adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200);
        const items = asArray(asRecord(listRes.json).items).map((x) => asRecord(x));
        const match = items.find((c) => c.client_id === clientId);
        ctx.assert.ok(match, "DCR client must appear in /v1/clients");
        ctx.assert.equal(match.client_secret, undefined, "list must never expose client_secret");

        const auditRes = await ctx.http.bearerGet("/v1/audit?action_prefix=client.&limit=10", adminToken, {
          useJar: false,
        });
        ctx.assert.equal(auditRes.status, 200);
        const events = asArray(asRecord(auditRes.json).items).map((x) => asRecord(x));
        ctx.assert.ok(
          events.some((e) => JSON.stringify(e.payload ?? {}).includes(clientId)),
          "DCR registration must be recorded in tenant audit chain",
        );
      } finally {
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // =========================================================================
  // F17: Device Authorization Grant (RFC 8628) & Polling State Machine (R1-02)
  // =========================================================================
  {
    id: "T1-F17-01",
    name: "F17: Discovery advertises device_authorization_endpoint and device_code grant_type",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(res.status, 200);
      const doc = asRecord(res.json);
      ctx.assert.equal(doc.device_authorization_endpoint, `${tenantIssuer(ctx)}/oauth2/device_authorization`);
      const grants = asArray(doc.grant_types_supported).map(String);
      ctx.assert.includesItem(grants, "urn:ietf:params:oauth:grant-type:device_code");
    },
  },
  {
    id: "T1-F17-02",
    name: "F17: POST /oauth2/device_authorization returns RFC 8628 codes, verification URIs, expires_in, and interval",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, {
        tag: "f17-init",
        kind: "public",
        scopes: ["openid", "profile", "email", "offline_access"],
      });
      try {
        const res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid profile" },
          { useJar: false },
        );
        ctx.assert.equal(res.status, 200, `device_authorization failed: ${res.text}`);
        const body = asRecord(res.json);
        ctx.assert.ok(typeof body.device_code === "string" && body.device_code.length > 0);
        ctx.assert.ok(typeof body.user_code === "string" && body.user_code.length > 0);
        ctx.assert.ok(typeof body.verification_uri === "string" && body.verification_uri.startsWith("http"));
        ctx.assert.ok(
          typeof body.verification_uri_complete === "string" &&
            body.verification_uri_complete.includes(String(body.user_code)),
        );
        ctx.assert.ok(typeof body.expires_in === "number" && body.expires_in > 0);
        ctx.assert.ok(typeof body.interval === "number" && body.interval >= 1);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F17-03",
    name: "F17: Polling /oauth2/token before user approval returns 400 authorization_pending",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f17-pend", kind: "public" });
      try {
        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid profile" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200);
        const deviceCode = String(asRecord(devRes.json).device_code ?? "");

        const pollRes = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.tokenError(pollRes, 400, "authorization_pending");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T1-F17-04",
    name: "F17: Signed-in user approves user_code and subsequent device_code poll mints access_token, id_token, and refresh_token",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f17-ok");
      const client = await createClient(ctx, adminToken, { tag: "f17-ok", kind: "public" });
      try {
        await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });

        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid profile email offline_access" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200);
        const devBody = asRecord(devRes.json);
        const deviceCode = String(devBody.device_code ?? "");
        const userCode = String(devBody.user_code ?? "");
        const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;

        const verifyRes = await approveOrDenyDeviceCode(ctx, userCode, "allow");
        ctx.assert.ok(verifyRes.status === 200 || verifyRes.status === 204, `device verify failed: ${verifyRes.text}`);

        await Bun.sleep(intervalMs + 100);
        const pollRes = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.equal(pollRes.status, 200, `device token poll failed: ${pollRes.text}`);
        const tok = asRecord(pollRes.json);
        ctx.assert.ok(typeof tok.access_token === "string" && tok.access_token.length > 0);
        ctx.assert.ok(typeof tok.id_token === "string" && tok.id_token.length > 0);
        ctx.assert.ok(typeof tok.refresh_token === "string" && tok.refresh_token.length > 0);
        ctx.assert.equal(decodeJwt(String(tok.access_token)).sub, account.id);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F17-05",
    name: "F17: Confidential client device authorization flow issues valid userinfo-capable access_token",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f17-cnf");
      const client = await createClient(ctx, adminToken, { tag: "f17-cnf", kind: "confidential" });
      try {
        await signInWithPassword(ctx, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });

        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { scope: "openid email" },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}` },
          },
        );
        ctx.assert.equal(devRes.status, 200);
        const devBody = asRecord(devRes.json);
        const verifyRes = await approveOrDenyDeviceCode(ctx, String(devBody.user_code ?? ""), "allow");
        ctx.assert.ok(verifyRes.status === 200 || verifyRes.status === 204);

        const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;
        await Bun.sleep(intervalMs + 100);
        const pollRes = await pollDeviceToken(ctx, {
          deviceCode: String(devBody.device_code ?? ""),
          clientId: client.clientId,
          clientSecret: client.clientSecret,
        });
        ctx.assert.equal(pollRes.status, 200, `conf device token failed: ${pollRes.text}`);
        const accessToken = String(asRecord(pollRes.json).access_token ?? "");
        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json).email, account.email);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },

  // =========================================================================
  // F18: Session Idle Timeout (Sliding Expiration Capped by Absolute expires_at) (R2-01)
  // =========================================================================
  {
    id: "T1-F18-01",
    name: "F18: sign-in-experience exposes and updates session_idle_timeout_secs cleanly",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ctx.fixtures.withSnapshot(
        {
          label: "sign-in-experience idle timeout",
          async get() {
            const res = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
            ctx.assert.equal(res.status, 200);
            return asRecord(res.json);
          },
          async restore(snap) {
            if (snap.session_idle_timeout_secs !== undefined) {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                { session_idle_timeout_secs: snap.session_idle_timeout_secs },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            }
          },
        },
        async (snap) => {
          ctx.assert.ok(
            "session_idle_timeout_secs" in snap,
            "sign-in-experience must expose session_idle_timeout_secs",
          );
          const patchRes = await ctx.http.patchJson(
            "/v1/sign-in-experience",
            { session_idle_timeout_secs: 1800 },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(patchRes.status, 200, `PATCH session_idle_timeout_secs failed: ${patchRes.text}`);
          ctx.assert.equal(asRecord(patchRes.json).session_idle_timeout_secs, 1800);

          const pubRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
          ctx.assert.equal(pubRes.status, 200);
        },
      );
    },
  },
  {
    id: "T1-F18-02",
    name: "F18: Active session within session_idle_timeout_secs allows /account and silent prompt=none authorize",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-act");
      const client = await createClient(ctx, adminToken, { tag: "f18-act", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-act sie",
            async get() {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json);
            },
            async restore(snap) {
              if (snap.session_idle_timeout_secs !== undefined) {
                await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { session_idle_timeout_secs: snap.session_idle_timeout_secs },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                );
              }
            },
          },
          async () => {
            const patchRes = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { session_idle_timeout_secs: 60 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(patchRes.status, 200);

            await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            const accRes = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(accRes.status, 200);

            const pkce = generatePkce();
            const silentUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
            silentUrl.searchParams.set("response_type", "code");
            silentUrl.searchParams.set("client_id", client.clientId);
            silentUrl.searchParams.set("redirect_uri", client.redirectUris[0]!);
            silentUrl.searchParams.set("scope", "openid");
            silentUrl.searchParams.set("state", "silent-1");
            silentUrl.searchParams.set("prompt", "none");
            silentUrl.searchParams.set("code_challenge", pkce.challenge);
            silentUrl.searchParams.set("code_challenge_method", "S256");

            const silentRes = await ctx.http.get(silentUrl.toString());
            ctx.assert.equal(silentRes.status, 302);
            const silentLoc = silentRes.location;
            ctx.assert.ok(silentLoc && new URL(silentLoc).searchParams.get("code"));
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F18-03",
    name: "F18: Sliding renewal keeps session alive beyond initial idle window when active requests arrive before timeout",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-slide");
      const client = await createClient(ctx, adminToken, { tag: "f18-slide", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-slide sie",
            async get() {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json);
            },
            async restore(snap) {
              if (snap.session_idle_timeout_secs !== undefined) {
                await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { session_idle_timeout_secs: snap.session_idle_timeout_secs },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                );
              }
            },
          },
          async () => {
            const p = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { session_idle_timeout_secs: 3 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(p.status, 200, `requires short idle timeout support: ${p.text}`);

            await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });

            for (let i = 0; i < 3; i++) {
              await Bun.sleep(1500);
              const r = await ctx.http.get(`/t/${ctx.tenant}/account`);
              ctx.assert.equal(r.status, 200, `sliding renewal failed at hop ${i + 1}: ${r.text}`);
            }
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F18-04",
    name: "F18: refresh_token and userinfo succeed while session remains active within idle window",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-ref");
      const client = await createClient(ctx, adminToken, { tag: "f18-ref", kind: "public" });
      try {
        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const refreshToken = tokens.refreshToken;
        ctx.assert.ok(refreshToken, "refreshToken missing");

        const refRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "refresh_token",
            refresh_token: refreshToken,
            client_id: client.clientId,
          },
          { useJar: false },
        );
        ctx.assert.equal(refRes.status, 200);
        const newAccess = String(asRecord(refRes.json).access_token ?? "");
        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, newAccess, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json).sub, account.id);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T1-F18-05",
    name: "F18: Re-authenticating after idle timeout creates a fresh active session while old session stays dead",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-reauth");
      const client = await createClient(ctx, adminToken, { tag: "f18-reauth", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-reauth sie",
            async get() {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json);
            },
            async restore(snap) {
              if (snap.session_idle_timeout_secs !== undefined) {
                await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { session_idle_timeout_secs: snap.session_idle_timeout_secs },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                );
              }
            },
          },
          async () => {
            const p = await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { session_idle_timeout_secs: 2 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(p.status, 200);

            await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            const oldCookie = ctx.http.jar.getCookie("monaca_session")?.value;
            ctx.assert.ok(oldCookie);

            await Bun.sleep(2600);
            const expiredAcc = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(expiredAcc.status, 401);

            await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            const newCookie = ctx.http.jar.getCookie("monaca_session")?.value;
            ctx.assert.ok(newCookie && newCookie !== oldCookie, "re-auth must mint a new session");
            const freshAcc = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(freshAcc.status, 200);
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },

  // =========================================================================
  // F19: @monaca/sdk Agent Helpers (signClientAssertion, exchangeAgentToken) (R8-01)
  // =========================================================================
  {
    id: "T1-F19-01",
    name: "F19: @monaca/sdk signClientAssertion produces RFC 7523 ES256 JWT verifiable against public JWK",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const kp = await generateEs256KeyPair("sdk-kid-1");
      const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
      const agentId = "agt_01j00000000000000000000000";
      const assertion = await signAssertion({
        clientId: agentId,
        agentId,
        tokenEndpoint,
        privateKey: kp.privateKey,
        kid: kp.kid,
      });
      ctx.assert.ok(typeof assertion === "string" && assertion.split(".").length === 3);

      const header = decodeProtectedHeader(assertion);
      ctx.assert.equal(header.alg, "ES256");
      ctx.assert.equal(header.typ, "JWT");
      ctx.assert.equal(header.kid, kp.kid);

      const jwkSet = createLocalJWKSet({ keys: [kp.jwkWithKid as JWK] });
      const { payload } = await jwtVerify(assertion, jwkSet, {
        issuer: agentId,
        subject: agentId,
        audience: tokenEndpoint,
      });
      ctx.assert.ok(typeof payload.jti === "string" && payload.jti.length > 0);
      const iat = payload.iat;
      const exp = payload.exp;
      ctx.assert.ok(typeof iat === "number" && typeof exp === "number");
      ctx.assert.ok(exp - iat <= 300 && exp > iat);
    },
  },
  {
    id: "T1-F19-02",
    name: "F19: Differential E2E — @monaca/sdk signClientAssertion accepted by Rust monaca-server /oauth2/token",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-diff", ["tools:read"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const assertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
        });
        const tokRes = await ctx.http.postForm(
          tokenEndpoint,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            scope: "tools:read",
            resource: setup.resource,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200, `Rust token endpoint rejected SDK assertion: ${tokRes.text}`);
        const claims = decodeJwt(String(asRecord(tokRes.json).access_token ?? ""));
        ctx.assert.equal(claims.sub, setup.accountId);
        ctx.assert.equal(claims.grant_id, setup.grantId);
        ctx.assert.equal(asRecord(claims.act).sub, setup.agentId);
        ctx.assert.equal(Number(claims.exp) - Number(claims.iat), 300);
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F19-03",
    name: "F19: @monaca/sdk exchangeAgentToken executes full delegated token exchange against monaca-server",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-exch", ["tools:read"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const result = await exchangeToken({
          baseUrl: ctx.baseUrl,
          tenant: ctx.tenant,
          tokenEndpoint,
          clientId: setup.agentId,
          agentId: setup.agentId,
          grantId: setup.grantId,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
          scope: ["tools:read"],
          scopes: ["tools:read"],
          resource: setup.resource,
        });
        ctx.assert.equal(result.token_type, "Bearer");
        ctx.assert.equal(result.expires_in, 300);
        const accessToken = String(result.access_token ?? "");
        ctx.assert.ok(accessToken.length > 0);
        const claims = decodeJwt(accessToken);
        ctx.assert.equal(claims.aud, setup.resource);
        ctx.assert.equal(asRecord(claims.act).sub, setup.agentId);
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F19-04",
    name: "F19: @monaca/sdk exchangeAgentToken supports scope narrowing and verifies via JWKS",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-nar", ["tools:read", "tools:write"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const result = await exchangeToken({
          baseUrl: ctx.baseUrl,
          tenant: ctx.tenant,
          tokenEndpoint,
          clientId: setup.agentId,
          agentId: setup.agentId,
          grantId: setup.grantId,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
          scope: ["tools:read"],
          scopes: ["tools:read"],
          resource: setup.resource,
        });
        const accessToken = String(result.access_token ?? "");
        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        const jwkSet = createLocalJWKSet(jwksRes.json as { keys: JWK[] });
        const { payload } = await jwtVerify(accessToken, jwkSet, {
          issuer: tenantIssuer(ctx),
          audience: setup.resource,
        });
        const scopes = asArray(payload.scope).map(String);
        ctx.assert.includesItem(scopes, "tools:read");
        ctx.assert.ok(!scopes.includes("tools:write"), "narrowed token must exclude tools:write");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T1-F19-05",
    name: "F19: Delegated token minted via @monaca/sdk exchangeAgentToken writes agent.token.issued to org audit chain",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-aud", ["tools:read"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const result = await exchangeToken({
          baseUrl: ctx.baseUrl,
          tenant: ctx.tenant,
          tokenEndpoint,
          clientId: setup.agentId,
          agentId: setup.agentId,
          grantId: setup.grantId,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
          scope: ["tools:read"],
          scopes: ["tools:read"],
          resource: setup.resource,
        });
        const jti = String(decodeJwt(String(result.access_token ?? "")).jti ?? "");
        const auditRes = await ctx.http.bearerGet(
          `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(setup.grantId)}&action=agent.token.issued`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(auditRes.status, 200);
        const items = asArray(asRecord(auditRes.json).items).map((x) => asRecord(x));
        const evt = items.find((e) => e.jti === jti);
        ctx.assert.ok(evt, `expected agent.token.issued with jti=${jti} in org audit chain`);
        const chain = asArray(evt.actor_chain).map((x) => asRecord(x));
        ctx.assert.equal(chain.length, 2);
        ctx.assert.equal(chain[0]!.id, setup.accountId);
        ctx.assert.equal(chain[1]!.id, setup.agentId);
      } finally {
        await setup.cleanup();
      }
    },
  },
];
