import { SignJWT } from "jose";
import {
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
      display_name: `M2 Neg ${label}`,
      password,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createAccount(${label}) status: ${res.text}`);
  const id = String(asRecord(res.json).id ?? "");
  ctx.assert.ok(id.startsWith("acc_"));

  const member = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: id, role: "member" },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(member.status, 201, `createAccount(${label}) org membership: ${member.text}`);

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
  },
): Promise<{
  id: string;
  clientId: string;
  clientSecret?: string;
  redirectUris: string[];
}> {
  const clientId = shortClientId(opts.tag);
  const redirectUris = opts.redirectUris ?? ["https://rp.e2e.test/callback"];
  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E Neg ${opts.tag}`,
      kind: opts.kind,
      redirect_uris: redirectUris,
      post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
      cors_allowed_origins: [],
      is_third_party: false,
    },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createClient(${clientId}) status: ${res.text}`);
  const body = asRecord(res.json);
  const id = String(body.id ?? "");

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
  };
}

async function deleteClientNow(ctx: TestContext, adminToken: string, id: string): Promise<void> {
  await ctx.http.delete(`/v1/clients/${id}`, {
    useJar: false,
    headers: { authorization: `Bearer ${adminToken}` },
  });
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
    { name, description: `E2E neg role ${label}`, permissions },
    {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    },
  );
  ctx.assert.equal(res.status, 201, `createRole(${label}) status: ${res.text}`);
  const id = String(asRecord(res.json).id ?? "");

  ctx.fixtures.registerCleanup(`delete role ${id}`, async () => {
    await ctx.http.delete(`/v1/roles/${id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return { id, name };
}

async function createResource(
  ctx: TestContext,
  adminToken: string,
  label: string,
  scopes: string[],
): Promise<{ id: string; identifier: string }> {
  const identifier = `https://api-${crypto.randomUUID().slice(0, 8)}.e2e.test/v1`;
  const res = await ctx.http.postJson(
    "/v1/resources",
    { name: `NegRes ${label}`.slice(0, 80), identifier, scopes },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `createResource(${label}) status: ${res.text}`);
  const id = String(asRecord(res.json).id ?? "");

  ctx.fixtures.registerCleanup(`delete resource ${id}`, async () => {
    await ctx.http.delete(`/v1/resources/${id}`, {
      useJar: false,
      headers: { authorization: `Bearer ${adminToken}` },
    });
  });

  return { id, identifier };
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
  },
): Promise<{ accessToken: string; idToken?: string; refreshToken?: string }> {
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

  const authRes = await ctx.http.get(authUrl.toString());
  ctx.assert.equal(authRes.status, 302, `authorize status: ${authRes.text}`);
  const location = authRes.location;
  ctx.assert.ok(location, "authorize Location missing");
  const locUrl = new URL(location, ctx.baseUrl);
  let code = locUrl.searchParams.get("code");
  if (!code) {
    const iid = locUrl.searchParams.get("interaction");
    ctx.assert.ok(iid, "missing interaction id");
    const signInRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
      email: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
    const redirectTo = String(asRecord(signInRes.json).redirect_to ?? "");
    code = new URL(redirectTo, ctx.baseUrl).searchParams.get("code");
  }
  ctx.assert.ok(code, "authorization code missing");

  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: opts.redirectUri,
    code_verifier: pkce.verifier,
  };
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else {
    form.client_id = opts.clientId;
  }

  const tokRes = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false, headers });
  ctx.assert.equal(tokRes.status, 200, `token failed: ${tokRes.text}`);
  const tokBody = asRecord(tokRes.json);
  return {
    accessToken: String(tokBody.access_token ?? ""),
    idToken: typeof tokBody.id_token === "string" ? tokBody.id_token : undefined,
    refreshToken: typeof tokBody.refresh_token === "string" ? tokBody.refresh_token : undefined,
  };
}

async function setupAgentWithGrant(
  ctx: TestContext,
  adminToken: string,
  tag: string,
  scopes = ["tools:read"],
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
  ctx.assert.equal(memRes.status, 201);

  const agRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents`,
    { name: `NegAgent ${tag}`, description: `Neg ${tag}`, owner_account_id: account.id },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agRes.status, 201);
  const agentId = String(asRecord(agRes.json).id ?? "");

  const keyMaterial = await generateEs256KeyPair(`neg-${tag}-${crypto.randomUUID().slice(0, 6)}`);
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/agents/${agentId}/keys`,
    { public_jwk: keyMaterial.publicJwk, alg: "ES256", kid: keyMaterial.kid },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201);
  const keyId = String(asRecord(keyRes.json).id ?? "");

  const resource = `${ctx.baseUrl}/mcp/demo`;
  const grantRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/grants`,
    { agent_id: agentId, account_id: account.id, scopes, resource },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(grantRes.status, 201);
  const grantId = String(asRecord(grantRes.json).id ?? "");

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
  ctx.fixtures.registerCleanup(`agent neg setup ${agentId}`, cleanup);

  return { accountId: account.id, email: account.email, agentId, keyId, grantId, resource, keyMaterial, cleanup };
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

// --- M2 Tier 2 Tests (F11–F19, >=45 boundary/corner/negative tests) ---

export const tests: TestCase[] = [
  // =========================================================================
  // F11: Front-Channel Logout Discovery Truth (R1-03)
  // =========================================================================
  {
    id: "T2-F11-01",
    name: "F11: Discovery must not falsely advertise frontchannel_logout_supported=true when end-session emits no iframes",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const doc = asRecord(discRes.json);
      const endRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/end-session`, { useJar: false });
      ctx.assert.equal(endRes.status, 200);
      const hasIframe = /<iframe\b/i.test(endRes.text);
      if (!hasIframe) {
        ctx.assert.notEqual(
          doc.frontchannel_logout_supported,
          true,
          "discovery falsely claims frontchannel_logout_supported=true without iframe support",
        );
      }
    },
  },
  {
    id: "T2-F11-02",
    name: "F11: frontchannel_logout_session_supported cannot be true while frontchannel_logout_supported is false",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const discRes = await ctx.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false });
      ctx.assert.equal(discRes.status, 200);
      const doc = asRecord(discRes.json);
      ctx.assert.equal(doc.frontchannel_logout_supported, false);
      ctx.assert.equal(doc.frontchannel_logout_session_supported, false);
    },
  },
  {
    id: "T2-F11-03",
    name: "F11: Unregistered post_logout_redirect_uri on end-session is rejected 400 MONACA_INVALID_REQUEST with no iframe",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, {
        tag: "f11-unreg",
        kind: "public",
        postLogoutRedirectUris: ["https://rp.e2e.test/allowed-logout"],
      });
      try {
        const res = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?client_id=${encodeURIComponent(client.clientId)}&post_logout_redirect_uri=${encodeURIComponent("https://evil.e2e.test/steal")}`,
          { useJar: false },
        );
        ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
        ctx.assert.ok(!res.text.includes("<iframe"));
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F11-04",
    name: "F11: end-session with post_logout_redirect_uri and no client_id or id_token_hint fails 400 MONACA_INVALID_REQUEST",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const res = await ctx.http.get(
        `/t/${ctx.tenant}/oauth2/end-session?post_logout_redirect_uri=${encodeURIComponent("https://rp.e2e.test/out")}`,
        { useJar: false },
      );
      ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F11-05",
    name: "F11: end-session rejects mismatched id_token_hint aud vs client_id with 400 MONACA_INVALID_REQUEST",
    featureId: "F11",
    reqId: "R1-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f11-mis");
      const c1 = await createClient(ctx, adminToken, {
        tag: "f11-c1",
        kind: "public",
        postLogoutRedirectUris: ["https://rp.e2e.test/out1"],
      });
      const c2 = await createClient(ctx, adminToken, {
        tag: "f11-c2",
        kind: "public",
        postLogoutRedirectUris: ["https://rp.e2e.test/out2"],
      });
      try {
        const tokens = await signInWithPassword(ctx, {
          clientId: c1.clientId,
          redirectUri: c1.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const idToken = tokens.idToken;
        ctx.assert.ok(idToken, "id_token required");
        const res = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/end-session`, {
          id_token_hint: idToken,
          client_id: c2.clientId,
          post_logout_redirect_uri: "https://rp.e2e.test/out2",
        });
        ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteClientNow(ctx, adminToken, c2.id);
        await deleteClientNow(ctx, adminToken, c1.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },

  // =========================================================================
  // F12: Real /healthz Liveness vs DB-Probing /readyz Readiness (R11-01)
  // =========================================================================
  {
    id: "T2-F12-01",
    name: "F12: POST /readyz (unsupported method) is rejected cleanly (405, never 200 or 500)",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const res = await ctx.http.postJson("/readyz", {}, { useJar: false });
      ctx.assert.equal(res.status, 405, `expected 405 for POST /readyz, got ${res.status}`);
    },
  },
  {
    id: "T2-F12-02",
    name: "F12: DELETE /healthz is rejected cleanly without 200 or 500",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const res = await ctx.http.delete("/healthz", { useJar: false });
      ctx.assert.ok(res.status === 405 || res.status === 404, `unexpected DELETE /healthz status ${res.status}`);
    },
  },
  {
    id: "T2-F12-03",
    name: "F12: Unknown health/readiness subpaths (/health, /readyz/db, /healthz/db) return 404",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      for (const path of ["/health", "/readyz/db", "/healthz/db"]) {
        const res = await ctx.http.get(path, { useJar: false });
        ctx.assert.equal(res.status, 404, `${path} must return 404, got ${res.status}`);
      }
    },
  },
  {
    id: "T2-F12-04",
    name: "F12: /internal/health rejects missing or wrong X-Monaca-Internal-Secret while /readyz remains public",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const noSecret = await ctx.http.get("/internal/health", { useJar: false });
      if (noSecret.status === 404) {
        ctx.skip("/internal/health not mounted on gateway origin");
      }
      ctx.assert.problem(noSecret, 401, "MONACA_UNAUTHORIZED");
      const badSecret = await ctx.http.get("/internal/health", {
        useJar: false,
        headers: { "x-monaca-internal-secret": "wrong-internal-secret" },
      });
      ctx.assert.problem(badSecret, 401, "MONACA_UNAUTHORIZED");
    },
  },
  {
    id: "T2-F12-05",
    name: "F12: /readyz with invalid Bearer token and Accept: text/html does not leak DB credentials or stack traces",
    featureId: "F12",
    reqId: "R11-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const probe = await ctx.http.get("/readyz", { useJar: false });
      if (probe.status === 404) {
        ctx.skip("/readyz not yet mounted on target server");
      }
      const res = await ctx.http.get("/readyz", {
        useJar: false,
        headers: {
          accept: "text/html",
          authorization: "Bearer invalid.jwt.token",
        },
      });
      ctx.assert.equal(res.status, 200);
      ctx.assert.ok(!res.text.includes("postgres://"), "response must never expose DSN");
      ctx.assert.ok(!res.text.includes("password"), "response must never expose credentials");
    },
  },

  // =========================================================================
  // F13: Tenant Audit Chain API & Resources API + Read-Tier Guards (R7-01, R7-03)
  // =========================================================================
  {
    id: "T2-F13-01",
    name: "F13: management:read user is blocked (403 MONACA_INSUFFICIENT_SCOPE) from POST/PATCH/DELETE /v1/resources",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f13-ro");
      const role = await createRole(ctx, adminToken, "f13-ro", ["management:read"]);
      const existingRes = await createResource(ctx, adminToken, "f13-ro-target", ["items:read"]);
      const client = await createClient(ctx, adminToken, {
        tag: "f13-ro",
        kind: "public",
        scopes: ["openid", "profile", "email", "offline_access", "management:read"],
      });
      try {
        const assign = await ctx.http.postJson(
          `/v1/accounts/${account.id}/roles/${role.id}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(assign.status, 204);

        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
          scope: "openid profile email offline_access management:read",
          resource: `${ctx.baseUrl}/v1`,
        });

        const createAttempt = await ctx.http.postJson(
          "/v1/resources",
          { name: "Blocked", identifier: "https://blocked.e2e.test/v1", scopes: ["x:y"] },
          { useJar: false, headers: { authorization: `Bearer ${tokens.accessToken}` } },
        );
        ctx.assert.problem(createAttempt, 403, "MONACA_INSUFFICIENT_SCOPE");

        const patchAttempt = await ctx.http.patchJson(
          `/v1/resources/${existingRes.id}`,
          { name: "Tampered" },
          { useJar: false, headers: { authorization: `Bearer ${tokens.accessToken}` } },
        );
        ctx.assert.problem(patchAttempt, 403, "MONACA_INSUFFICIENT_SCOPE");

        const delAttempt = await ctx.http.delete(`/v1/resources/${existingRes.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tokens.accessToken}` },
        });
        ctx.assert.problem(delAttempt, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await ctx.http.delete(`/v1/resources/${existingRes.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await ctx.http.delete(`/v1/roles/${role.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F13-02",
    name: "F13: Unauthenticated caller and delegated agent token are rejected on GET /v1/audit and GET /v1/resources",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const noAuthAudit = await ctx.http.get("/v1/audit", { useJar: false });
      ctx.assert.problem(noAuthAudit, 401, "MONACA_UNAUTHORIZED");
      const noAuthRes = await ctx.http.get("/v1/resources", { useJar: false });
      ctx.assert.problem(noAuthRes, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f13-ag", ["tools:read"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const assertion = await signClientAssertion({
          clientId: setup.agentId,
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
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200);
        const agentToken = String(asRecord(tokRes.json).access_token ?? "");

        const agAudit = await ctx.http.bearerGet("/v1/audit", agentToken, { useJar: false });
        ctx.assert.equal(agAudit.status, 401);
        const agResources = await ctx.http.bearerGet("/v1/resources", agentToken, { useJar: false });
        ctx.assert.equal(agResources.status, 401);
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F13-03",
    name: "F13: GET /v1/audit rejects inverted from>=to, invalid RFC 3339 timestamps, and clamps extreme limits",
    featureId: "F13",
    reqId: "R7-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const inverted = await ctx.http.bearerGet(
        "/v1/audit?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z",
        adminToken,
        { useJar: false },
      );
      ctx.assert.problem(inverted, 400, "MONACA_INVALID_REQUEST");

      const equalBounds = await ctx.http.bearerGet(
        "/v1/audit?from=2026-11-01T00:00:00Z&to=2026-11-01T00:00:00Z",
        adminToken,
        { useJar: false },
      );
      ctx.assert.problem(equalBounds, 400, "MONACA_INVALID_REQUEST");

      const badTime = await ctx.http.bearerGet("/v1/audit?from=not-a-timestamp", adminToken, { useJar: false });
      ctx.assert.problem(badTime, 400, "MONACA_INVALID_REQUEST");

      const badBefore = await ctx.http.bearerGet("/v1/audit?before=abc", adminToken, { useJar: false });
      ctx.assert.equal(badBefore.status, 400);

      const minClamp = await ctx.http.bearerGet("/v1/audit?limit=0", adminToken, { useJar: false });
      ctx.assert.equal(minClamp.status, 200);
      ctx.assert.equal(asRecord(minClamp.json).limit, 1);

      const maxClamp = await ctx.http.bearerGet("/v1/audit?limit=9999", adminToken, { useJar: false });
      ctx.assert.equal(maxClamp.status, 200);
      ctx.assert.equal(asRecord(maxClamp.json).limit, 200);
    },
  },
  {
    id: "T2-F13-04",
    name: "F13: POST /v1/resources rejects relative URI, empty/oversize name, invalid scope grammar, and duplicate identifier",
    featureId: "F13",
    reqId: "R7-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const relUri = await ctx.http.postJson(
        "/v1/resources",
        { name: "Rel", identifier: "/relative/api", scopes: ["items:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(relUri, 400, "MONACA_INVALID_REQUEST");

      const emptyName = await ctx.http.postJson(
        "/v1/resources",
        { name: "   ", identifier: "https://ok.e2e.test/v1", scopes: ["items:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(emptyName, 400, "MONACA_INVALID_REQUEST");

      const badScope = await ctx.http.postJson(
        "/v1/resources",
        { name: "BadScope", identifier: "https://ok2.e2e.test/v1", scopes: ["INVALID SCOPE!"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badScope, 400, "MONACA_INVALID_REQUEST");

      const created = await createResource(ctx, adminToken, "f13-dup", ["items:read"]);
      try {
        const dup = await ctx.http.postJson(
          "/v1/resources",
          { name: "Dup", identifier: created.identifier, scopes: ["items:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.problem(dup, 409, "MONACA_RESOURCE_EXISTS");
      } finally {
        await ctx.http.delete(`/v1/resources/${created.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T2-F13-05",
    name: "F13: Resource endpoints reject malformed IDs (400), unknown res_ IDs (404), and empty PATCH (400)",
    featureId: "F13",
    reqId: "R7-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const badId = await ctx.http.bearerGet("/v1/resources/not-a-resource-id", adminToken, { useJar: false });
      ctx.assert.problem(badId, 400, "MONACA_INVALID_REQUEST");

      const missingId = await ctx.http.bearerGet("/v1/resources/res_01j00000000000000000000000", adminToken, {
        useJar: false,
      });
      ctx.assert.problem(missingId, 404, "MONACA_NOT_FOUND");

      const created = await createResource(ctx, adminToken, "f13-empty-p", ["items:read"]);
      try {
        const emptyPatch = await ctx.http.patchJson(
          `/v1/resources/${created.id}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.problem(emptyPatch, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await ctx.http.delete(`/v1/resources/${created.id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // =========================================================================
  // F14: Contract Parity, Threat-Model & Discovery-to-Code Truth Checks (R10-03, R13)
  // =========================================================================
  {
    id: "T2-F14-01",
    name: "F14: Implicit/hybrid response_type=token and id_token (not in response_types_supported) are rejected",
    featureId: "F14",
    reqId: "R10-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f14-imp", kind: "public" });
      const pkce = generatePkce();
      try {
        for (const rt of ["token", "id_token", "code id_token"]) {
          const url = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
          url.searchParams.set("response_type", rt);
          url.searchParams.set("client_id", client.clientId);
          url.searchParams.set("redirect_uri", client.redirectUris[0]!);
          url.searchParams.set("scope", "openid");
          url.searchParams.set("state", "imp-1");
          url.searchParams.set("code_challenge", pkce.challenge);
          url.searchParams.set("code_challenge_method", "S256");

          const res = await ctx.http.get(url.toString(), { useJar: false });
          ctx.assert.equal(res.status, 302, `response_type=${rt} must redirect error`);
          const locStr = res.location;
          ctx.assert.ok(locStr, "missing redirect location");
          const loc = new URL(locStr);
          const err = loc.searchParams.get("error");
          ctx.assert.ok(
            err === "unsupported_response_type" || err === "invalid_request",
            `unexpected error for ${rt}: ${String(err)}`,
          );
          ctx.assert.equal(loc.searchParams.get("code"), null);
          ctx.assert.equal(loc.hash, "");
        }
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F14-02",
    name: "F14: Plain PKCE (code_challenge_method=plain) and missing code_challenge are rejected per discovery",
    featureId: "F14",
    reqId: "R10-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f14-plain", kind: "public" });
      try {
        const plainUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
        plainUrl.searchParams.set("response_type", "code");
        plainUrl.searchParams.set("client_id", client.clientId);
        plainUrl.searchParams.set("redirect_uri", client.redirectUris[0]!);
        plainUrl.searchParams.set("scope", "openid");
        plainUrl.searchParams.set("state", "plain-1");
        plainUrl.searchParams.set("code_challenge", "a".repeat(43));
        plainUrl.searchParams.set("code_challenge_method", "plain");

        const plainRes = await ctx.http.get(plainUrl.toString(), { useJar: false });
        ctx.assert.equal(plainRes.status, 302);
        ctx.assert.equal(new URL(plainRes.location!).searchParams.get("error"), "invalid_request");

        const missingUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
        missingUrl.searchParams.set("response_type", "code");
        missingUrl.searchParams.set("client_id", client.clientId);
        missingUrl.searchParams.set("redirect_uri", client.redirectUris[0]!);
        missingUrl.searchParams.set("scope", "openid");
        missingUrl.searchParams.set("state", "miss-1");

        const missingRes = await ctx.http.get(missingUrl.toString(), { useJar: false });
        ctx.assert.equal(missingRes.status, 302);
        ctx.assert.equal(new URL(missingRes.location!).searchParams.get("error"), "invalid_request");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F14-03",
    name: "F14: Unsupported grant_type=password (not in grant_types_supported) is rejected with 400 unsupported_grant_type",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f14-gt", kind: "confidential" });
      try {
        const res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "password", username: "a@b.c", password: "x" },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}` },
          },
        );
        ctx.assert.tokenError(res, 400, "unsupported_grant_type");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F14-04",
    name: "F14: Non-ES256 DPoP proof (alg=none / HS256) is rejected with 400 invalid_dpop_proof",
    featureId: "F14",
    reqId: "R10-03",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f14-badalg", kind: "confidential" });
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const hsProof = await new SignJWT({
          htm: "POST",
          htu: tokenEndpoint,
          iat: Math.floor(Date.now() / 1000),
          jti: crypto.randomUUID(),
        })
          .setProtectedHeader({ alg: "HS256", typ: "dpop+jwt" })
          .sign(new TextEncoder().encode("secret-key-at-least-32-bytes-long!!"));

        const res = await ctx.http.postForm(
          tokenEndpoint,
          { grant_type: "client_credentials" },
          {
            useJar: false,
            headers: {
              authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret}`)}`,
              dpop: hsProof,
            },
          },
        );
        ctx.assert.tokenError(res, 400, "invalid_dpop_proof");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F14-05",
    name: "F14: Unknown discovery paths and nonexistent tenant discovery return 404 cleanly",
    featureId: "F14",
    reqId: "R13",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const paths = [
        `/t/${ctx.tenant}/.well-known/oauth-authorization-server`,
        "/.well-known/openid-configuration",
        "/t/nonexistent-tenant-999/.well-known/openid-configuration",
        `/t/${ctx.tenant}/.well-known/unknown-metadata`,
      ];
      for (const p of paths) {
        const res = await ctx.http.get(p, { useJar: false });
        ctx.assert.equal(res.status, 404, `expected 404 for ${p}, got ${res.status}`);
      }
    },
  },

  // =========================================================================
  // F15: ES256 JWKS kid Auto-Rotation, Overlap Window & Retirement (R1-06)
  // =========================================================================
  {
    id: "T2-F15-01",
    name: "F15: Retired kid is absent from JWKS and rejected by @monaca/core Verifier with MONACA_TOKEN_UNKNOWN_KID",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.available || !VerifierCtor) {
        ctx.skip("@monaca/core Verifier not available on this host");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const oldToken = await ctx.fixtures.getAdminToken(ctx.http);

      const listBefore = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
      ctx.assert.equal(listBefore.status, 200, `GET /v1/signing-keys failed: ${listBefore.text}`);
      const beforeItems = asArray(asRecord(listBefore.json).items ?? listBefore.json).map((x) => asRecord(x));
      const oldKey = beforeItems.find((k) => k.state === "active" || k.status === "active");
      ctx.assert.ok(oldKey, "missing active key before rotation");
      const oldKid = String(oldKey.kid ?? "");
      const oldKeyId = String(oldKey.id ?? oldKid);

      const rotRes = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        { overlap_secs: 1 },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

      await Bun.sleep(1200);
      let jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
      ctx.assert.equal(jwksRes.status, 200);
      let jwksArr = asArray(asRecord(jwksRes.json).keys).map((x) => asRecord(x));
      if (jwksArr.some((k) => k.kid === oldKid)) {
        const retPost = await ctx.http.postJson(
          `/v1/signing-keys/${encodeURIComponent(oldKeyId)}/retire`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        if (retPost.status === 404) {
          await ctx.http.delete(`/v1/signing-keys/${encodeURIComponent(oldKeyId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        jwksArr = asArray(asRecord(jwksRes.json).keys).map((x) => asRecord(x));
      }

      ctx.assert.ok(!jwksArr.some((k) => k.kid === oldKid), `retired kid ${oldKid} must be absent from JWKS`);

      const verifier = new VerifierCtor();
      verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
      const err = await ctx.assert.throwsAsync(async () => {
        verifier.verifyAccessToken(oldToken, {
          issuer: tenantIssuer(ctx),
          audience: `${ctx.baseUrl}/v1`,
        });
      }, "expected Verifier to reject retired kid token");
      const code = (err as { code?: unknown }).code;
      ctx.assert.ok(
        code === "MONACA_TOKEN_UNKNOWN_KID" || err.message.includes("MONACA_TOKEN_UNKNOWN_KID"),
        `expected MONACA_TOKEN_UNKNOWN_KID, got code=${String(code)} msg=${err.message}`,
      );
    },
  },
  {
    id: "T2-F15-02",
    name: "F15: Unauthorized signing-key rotation rejected (401 unauthenticated, 403 management:read)",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const noAuth = await ctx.http.postJson("/v1/signing-keys/rotate", {}, { useJar: false });
      ctx.assert.problem(noAuth, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f15-ro");
      const role = await createRole(ctx, adminToken, "f15-ro", ["management:read"]);
      const client = await createClient(ctx, adminToken, {
        tag: "f15-ro",
        kind: "public",
        scopes: ["openid", "profile", "email", "offline_access", "management:read"],
      });
      try {
        await ctx.http.postJson(
          `/v1/accounts/${account.id}/roles/${role.id}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        const tokens = await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
          scope: "openid profile email offline_access management:read",
          resource: `${ctx.baseUrl}/v1`,
        });
        const roRot = await ctx.http.postJson(
          "/v1/signing-keys/rotate",
          {},
          { useJar: false, headers: { authorization: `Bearer ${tokens.accessToken}` } },
        );
        ctx.assert.problem(roRot, 403, "MONACA_INSUFFICIENT_SCOPE");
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
  {
    id: "T2-F15-03",
    name: "F15: GET /v1/signing-keys rejects unauthenticated callers and never leaks private key material",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const noAuth = await ctx.http.get("/v1/signing-keys", { useJar: false });
      ctx.assert.problem(noAuth, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const listRes = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
      ctx.assert.equal(listRes.status, 200);
      ctx.assert.ok(!listRes.text.includes('"d":'), "private key 'd' must never be exposed");
      ctx.assert.ok(!listRes.text.includes("PRIVATE KEY"), "PEM private key must never be exposed");
    },
  },
  {
    id: "T2-F15-04",
    name: "F15: Forged JWT carrying unknown kid is rejected by userinfo (401 invalid_token) and @monaca/core Verifier",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const kp = await generateEs256KeyPair("forged-unknown-kid-999");
      const now = Math.floor(Date.now() / 1000);
      const forged = await new SignJWT({
        iss: tenantIssuer(ctx),
        sub: "acc_01j00000000000000000000000",
        aud: tenantIssuer(ctx),
        scope: ["openid"],
        jti: crypto.randomUUID(),
      })
        .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: kp.kid })
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .sign(kp.privateKey);

      const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, forged, { useJar: false });
      ctx.assert.bearerChallenge(uiRes, 401, "invalid_token");

      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (ctx.capabilities.core.available && VerifierCtor) {
        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        const verifier = new VerifierCtor();
        verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
        const err = await ctx.assert.throwsAsync(async () => {
          verifier.verifyAccessToken(forged, {
            issuer: tenantIssuer(ctx),
            audience: tenantIssuer(ctx),
          });
        });
        const code = (err as { code?: unknown }).code;
        ctx.assert.ok(
          code === "MONACA_TOKEN_UNKNOWN_KID" || err.message.includes("MONACA_TOKEN_UNKNOWN_KID"),
          `expected MONACA_TOKEN_UNKNOWN_KID, got ${String(code)}`,
        );
      }
    },
  },
  {
    id: "T2-F15-05",
    name: "F15: Invalid rotation overlap_secs=-1 and retiring nonexistent key id are rejected cleanly",
    featureId: "F15",
    reqId: "R1-06",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const listRes = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
      ctx.assert.equal(listRes.status, 200, `signing-keys required: ${listRes.text}`);

      const negOverlap = await ctx.http.postJson(
        "/v1/signing-keys/rotate",
        { overlap_secs: -1 },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(negOverlap.status, 400);

      const retireMissing = await ctx.http.postJson(
        "/v1/signing-keys/nonexistent-kid-000/retire",
        {},
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.ok(
        retireMissing.status === 404 || retireMissing.status === 400,
        `expected 404/400 on missing key retire, got ${retireMissing.status}`,
      );
    },
  },

  // =========================================================================
  // F16: Dynamic Client Registration — DCR (RFC 7591 + IAT Policy + Quotas) (R1-01)
  // =========================================================================
  {
    id: "T2-F16-01",
    name: "F16: DCR rejects relative, wildcard, fragment, and javascript redirect_uris with 400 invalid_redirect_uri",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const badUris = [
        "/relative/callback",
        "https://*.example.test/callback",
        "https://app.example.test/cb#fragment",
        "javascript:alert(1)",
      ];
      for (const uri of badUris) {
        const res = await ctx.http.postJson(
          `/t/${ctx.tenant}/oauth2/register`,
          {
            client_name: "Bad Redirect DCR",
            redirect_uris: [uri],
            grant_types: ["authorization_code"],
            response_types: ["code"],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(res.status, 400, `expected 400 for redirect_uri=${uri}, got ${res.status} ${res.text}`);
        const err = asRecord(res.json).error;
        ctx.assert.equal(err, "invalid_redirect_uri", `expected invalid_redirect_uri for ${uri}, got ${String(err)}`);
      }
    },
  },
  {
    id: "T2-F16-02",
    name: "F16: DCR rejects invalid client metadata (implicit grant, missing redirect_uris, public client_credentials)",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const payloads: Array<{ label: string; body: Record<string, unknown> }> = [
        {
          label: "implicit grant_type",
          body: {
            client_name: "Implicit DCR",
            redirect_uris: ["https://app.e2e.test/cb"],
            grant_types: ["implicit"],
            response_types: ["token"],
          },
        },
        {
          label: "authorization_code with empty redirect_uris",
          body: {
            client_name: "Empty URIs",
            redirect_uris: [],
            grant_types: ["authorization_code"],
            response_types: ["code"],
          },
        },
        {
          label: "public client with client_credentials",
          body: {
            client_name: "Pub M2M",
            redirect_uris: ["https://app.e2e.test/cb"],
            grant_types: ["client_credentials"],
            token_endpoint_auth_method: "none",
          },
        },
      ];
      for (const p of payloads) {
        const res = await ctx.http.postJson(`/t/${ctx.tenant}/oauth2/register`, p.body, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(res.status, 400, `expected 400 for ${p.label}, got ${res.status} ${res.text}`);
        const err = asRecord(res.json).error;
        ctx.assert.equal(err, "invalid_client_metadata", `expected invalid_client_metadata for ${p.label}`);
      }
    },
  },
  {
    id: "T2-F16-03",
    name: "F16: DCR rejects missing or invalid Initial Access Token (IAT) with 401 when IAT policy is enforced",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ctx.fixtures.withSnapshot(
        {
          label: "f16 iat policy",
          async get() {
            const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
            ctx.assert.equal(r.status, 200);
            return asRecord(r.json);
          },
          async restore(snap) {
            if ("dcr_require_initial_access_token" in snap) {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                { dcr_require_initial_access_token: snap.dcr_require_initial_access_token },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            } else if ("dcr_iat_required" in snap) {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                { dcr_iat_required: snap.dcr_iat_required },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            }
          },
        },
        async (snap) => {
          if ("dcr_require_initial_access_token" in snap) {
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { dcr_require_initial_access_token: true },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
          } else if ("dcr_iat_required" in snap) {
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { dcr_iat_required: true },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
          }

          const missingIat = await ctx.http.postJson(
            `/t/${ctx.tenant}/oauth2/register`,
            {
              client_name: "No IAT",
              redirect_uris: ["https://no-iat.e2e.test/cb"],
            },
            { useJar: false },
          );
          ctx.assert.equal(missingIat.status, 401, `expected 401 without IAT, got ${missingIat.status}`);

          const forgedIat = await ctx.http.postJson(
            `/t/${ctx.tenant}/oauth2/register`,
            {
              client_name: "Bad IAT",
              redirect_uris: ["https://bad-iat.e2e.test/cb"],
            },
            { useJar: false, headers: { authorization: "Bearer invalid-iat-token-xyz" } },
          );
          ctx.assert.equal(forgedIat.status, 401, `expected 401 with bad IAT, got ${forgedIat.status}`);
        },
      );
    },
  },
  {
    id: "T2-F16-04",
    name: "F16: DCR cannot self-grant privileged monaca:admin scope",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        `/t/${ctx.tenant}/oauth2/register`,
        {
          client_name: "Priv Escalation DCR",
          redirect_uris: ["https://priv.e2e.test/cb"],
          grant_types: ["client_credentials"],
          token_endpoint_auth_method: "client_secret_basic",
          scope: "openid monaca:admin",
        },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      if (res.status === 201) {
        const body = asRecord(res.json);
        const cid = String(body.client_id ?? "");
        const deleteId = asStr(body, "id") ?? cid;
        const secret = String(body.client_secret ?? "");
        try {
          const scopesStr = String(body.scope ?? "");
          ctx.assert.ok(!scopesStr.includes("monaca:admin"), "DCR must never grant monaca:admin scope");
          const tokRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            { grant_type: "client_credentials", scope: "monaca:admin", resource: `${ctx.baseUrl}/v1` },
            { useJar: false, headers: { authorization: `Basic ${btoa(`${cid}:${secret}`)}` } },
          );
          ctx.assert.equal(tokRes.status, 400);
        } finally {
          await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
      } else {
        ctx.assert.equal(res.status, 400, `expected 400 rejecting monaca:admin DCR, got ${res.status}`);
      }
    },
  },
  {
    id: "T2-F16-05",
    name: "F16: DCR enforces client registration quota limit (403 MONACA_QUOTA_EXCEEDED or 429)",
    featureId: "F16",
    reqId: "R1-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const listRes = await ctx.http.bearerGet("/v1/clients", adminToken, { useJar: false });
      ctx.assert.equal(listRes.status, 200);
      const currentCount = asArray(asRecord(listRes.json).items).length;

      await ctx.fixtures.withSnapshot(
        {
          label: "f16 client quota",
          async get() {
            const r = await ctx.http.bearerGet("/v1/usage", adminToken, { useJar: false });
            ctx.assert.equal(r.status, 200);
            return asRecord(r.json);
          },
          async restore(snap) {
            if ("max_clients" in snap) {
              await ctx.http.patchJson(
                "/v1/usage",
                { max_clients: snap.max_clients },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            }
          },
        },
        async (snap) => {
          if ("max_clients" in snap) {
            const p = await ctx.http.patchJson(
              "/v1/usage",
              { max_clients: currentCount },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(p.status, 200);
          }
          const res = await ctx.http.postJson(
            `/t/${ctx.tenant}/oauth2/register`,
            {
              client_name: "Over Quota DCR",
              redirect_uris: ["https://quota.e2e.test/cb"],
              grant_types: ["authorization_code"],
              response_types: ["code"],
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          if (res.status === 201) {
            const body = asRecord(res.json);
            const cid = String(body.client_id ?? "");
            const deleteId = asStr(body, "id") ?? cid;
            await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
            throw new Error("Expected DCR quota limit rejection (403/429), but registration succeeded");
          }
          ctx.assert.ok(res.status === 403 || res.status === 429, `expected 403 or 429, got ${res.status} ${res.text}`);
        },
      );
    },
  },

  // =========================================================================
  // F17: Device Authorization Grant (RFC 8628) & Polling State Machine (R1-02)
  // =========================================================================
  {
    id: "T2-F17-01",
    name: "F17: Rapid polling faster than interval triggers 400 slow_down per RFC 8628 §3.5",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f17-slow", kind: "public" });
      try {
        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200, `device_authorization failed: ${devRes.text}`);
        const deviceCode = String(asRecord(devRes.json).device_code ?? "");

        const p1 = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.tokenError(p1, 400, "authorization_pending");

        const p2 = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.tokenError(p2, 400, "slow_down");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },
  {
    id: "T2-F17-02",
    name: "F17: User denial of user_code causes polling to return 400 access_denied",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f17-deny");
      const client = await createClient(ctx, adminToken, { tag: "f17-deny", kind: "public" });
      try {
        await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200);
        const devBody = asRecord(devRes.json);
        const verifyRes = await approveOrDenyDeviceCode(ctx, String(devBody.user_code ?? ""), "deny");
        ctx.assert.ok(verifyRes.status === 200 || verifyRes.status === 204, `deny failed: ${verifyRes.text}`);

        const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;
        await Bun.sleep(intervalMs + 100);
        const pollRes = await pollDeviceToken(ctx, {
          deviceCode: String(devBody.device_code ?? ""),
          clientId: client.clientId,
        });
        ctx.assert.tokenError(pollRes, 400, "access_denied");
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F17-03",
    name: "F17: Replay of redeemed device_code and cross-client redemption are rejected",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f17-rep");
      const c1 = await createClient(ctx, adminToken, { tag: "f17-r1", kind: "public" });
      const c2 = await createClient(ctx, adminToken, { tag: "f17-r2", kind: "public" });
      try {
        await signInWithPassword(ctx, {
          clientId: c1.clientId,
          redirectUri: c1.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: c1.clientId, scope: "openid" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200);
        const devBody = asRecord(devRes.json);
        const deviceCode = String(devBody.device_code ?? "");

        const wrongClient = await pollDeviceToken(ctx, { deviceCode, clientId: c2.clientId });
        ctx.assert.equal(wrongClient.status, 400);

        await approveOrDenyDeviceCode(ctx, String(devBody.user_code ?? ""), "allow");
        await Bun.sleep(Math.min(Number(devBody.interval ?? 1), 6) * 1000 + 100);
        const okRes = await pollDeviceToken(ctx, { deviceCode, clientId: c1.clientId });
        ctx.assert.equal(okRes.status, 200);

        const replay = await pollDeviceToken(ctx, { deviceCode, clientId: c1.clientId });
        ctx.assert.equal(replay.status, 400);
        const err = asRecord(replay.json).error;
        ctx.assert.ok(err === "invalid_grant" || err === "expired_token", `unexpected replay error: ${String(err)}`);
      } finally {
        await deleteClientNow(ctx, adminToken, c2.id);
        await deleteClientNow(ctx, adminToken, c1.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F17-04",
    name: "F17: Unauthenticated device verification (401) and unknown user_code (400/404) are rejected",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const noSession = await ctx.http.postJson(
        `/t/${ctx.tenant}/device/verify`,
        { user_code: "ABCD-EFGH", decision: "allow" },
        { useJar: false },
      );
      ctx.assert.equal(noSession.status, 401, `expected 401 without session, got ${noSession.status}`);

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f17-baduc");
      const client = await createClient(ctx, adminToken, { tag: "f17-baduc", kind: "public" });
      try {
        await signInWithPassword(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUris[0]!,
          email: account.email,
          password: account.password,
        });
        const badCode = await approveOrDenyDeviceCode(ctx, "ZZZZ-9999", "allow");
        ctx.assert.ok(badCode.status === 400 || badCode.status === 404, `expected 400/404, got ${badCode.status}`);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F17-05",
    name: "F17: Unknown device_code returns 400 invalid_grant/expired_token and unknown client_id on device_authorization fails",
    featureId: "F17",
    reqId: "R1-02",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const badClient = await ctx.http.postForm(
        `/t/${ctx.tenant}/oauth2/device_authorization`,
        { client_id: "unknown-dev-client-999", scope: "openid" },
        { useJar: false },
      );
      ctx.assert.ok(badClient.status === 400 || badClient.status === 401, `expected 400/401, got ${badClient.status}`);

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, { tag: "f17-unk", kind: "public" });
      try {
        const badPoll = await pollDeviceToken(ctx, {
          deviceCode: "nonexistent-device-code-000",
          clientId: client.clientId,
        });
        ctx.assert.equal(badPoll.status, 400);
        const err = asRecord(badPoll.json).error;
        ctx.assert.ok(err === "invalid_grant" || err === "expired_token", `unexpected error: ${String(err)}`);
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
      }
    },
  },

  // =========================================================================
  // F18: Session Idle Timeout (Sliding Expiration Capped by Absolute expires_at) (R2-01)
  // =========================================================================
  {
    id: "T2-F18-01",
    name: "F18: Idle session past session_idle_timeout_secs fails /account (401) and prompt=none (login_required)",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-exp");
      const client = await createClient(ctx, adminToken, { tag: "f18-exp", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-exp sie",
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
            ctx.assert.equal(p.status, 200, `PATCH session_idle_timeout_secs failed: ${p.text}`);

            await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            await Bun.sleep(2600);

            const accRes = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.problem(accRes, 401, "MONACA_UNAUTHORIZED");

            const pkce = generatePkce();
            const silentUrl = new URL(`${ctx.baseUrl}/t/${ctx.tenant}/oauth2/authorize`);
            silentUrl.searchParams.set("response_type", "code");
            silentUrl.searchParams.set("client_id", client.clientId);
            silentUrl.searchParams.set("redirect_uri", client.redirectUris[0]!);
            silentUrl.searchParams.set("scope", "openid");
            silentUrl.searchParams.set("state", "idle-sil");
            silentUrl.searchParams.set("prompt", "none");
            silentUrl.searchParams.set("code_challenge", pkce.challenge);
            silentUrl.searchParams.set("code_challenge_method", "S256");

            const silRes = await ctx.http.get(silentUrl.toString());
            ctx.assert.equal(silRes.status, 302);
            const silLoc = silRes.location;
            ctx.assert.ok(silLoc, "missing silent redirect location");
            ctx.assert.equal(new URL(silLoc).searchParams.get("error"), "login_required");
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F18-02",
    name: "F18: Expired idle session rejects refresh_token grant with 400 invalid_grant",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-refexp");
      const client = await createClient(ctx, adminToken, { tag: "f18-refexp", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-refexp sie",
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

            const tokens = await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            const refreshToken = tokens.refreshToken;
            ctx.assert.ok(refreshToken, "refreshToken missing");
            await Bun.sleep(2600);

            const refRes = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "refresh_token",
                refresh_token: refreshToken,
                client_id: client.clientId,
              },
              { useJar: false },
            );
            ctx.assert.tokenError(refRes, 400, "invalid_grant");
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F18-03",
    name: "F18: Expired idle session rejects /oauth2/userinfo with 401 invalid_token",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-uiexp");
      const client = await createClient(ctx, adminToken, { tag: "f18-uiexp", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-uiexp sie",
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

            const tokens = await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            await Bun.sleep(2600);

            const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tokens.accessToken, {
              useJar: false,
            });
            ctx.assert.bearerChallenge(uiRes, 401, "invalid_token");
          },
        );
      } finally {
        await deleteClientNow(ctx, adminToken, client.id);
        await deleteAccountNow(ctx, adminToken, account.id, account.email);
      }
    },
  },
  {
    id: "T2-F18-04",
    name: "F18: PATCH /v1/sign-in-experience rejects invalid session_idle_timeout_secs (<=0 or > session_ttl_secs)",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const getRes = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
      ctx.assert.equal(getRes.status, 200);
      const current = asRecord(getRes.json);
      ctx.assert.ok("session_idle_timeout_secs" in current, "session_idle_timeout_secs missing");

      const zeroRes = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { session_idle_timeout_secs: 0 },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(zeroRes, 400, "MONACA_INVALID_REQUEST");

      const negRes = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { session_idle_timeout_secs: -10 },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(negRes, 400, "MONACA_INVALID_REQUEST");

      const tooBig = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { session_idle_timeout_secs: 99_999_999 },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(tooBig, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F18-05",
    name: "F18: Attempting activity on an already-idle-expired session cannot resurrect it",
    featureId: "F18",
    reqId: "R2-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createAccount(ctx, adminToken, "f18-nores");
      const client = await createClient(ctx, adminToken, { tag: "f18-nores", kind: "public" });
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "f18-nores sie",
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

            const tokens = await signInWithPassword(ctx, {
              clientId: client.clientId,
              redirectUri: client.redirectUris[0]!,
              email: account.email,
              password: account.password,
            });
            const refreshToken = tokens.refreshToken;
            ctx.assert.ok(refreshToken, "refreshToken missing");
            await Bun.sleep(2600);

            const first = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(first.status, 401);

            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { session_idle_timeout_secs: 3600 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            const second = await ctx.http.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(second.status, 401);
            const ref = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              { grant_type: "refresh_token", refresh_token: refreshToken, client_id: client.clientId },
              { useJar: false },
            );
            ctx.assert.tokenError(ref, 400, "invalid_grant");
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
    id: "T2-F19-01",
    name: "F19: SDK assertion signed with wrong audience (aud != tokenEndpoint) is rejected 401 invalid_client",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-badaud");
      try {
        const assertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint: `${ctx.baseUrl}/v1`,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
        });
        const tokRes = await ctx.http.postForm(
          `${tenantIssuer(ctx)}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            scope: "tools:read",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(tokRes, 401, "invalid_client");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F19-02",
    name: "F19: Expired SDK client_assertion (exp in past / >300s lifetime) is rejected 401 invalid_client",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-exp");
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const expiredAssertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
          iat: Math.floor(Date.now() / 1000) - 600,
          expSeconds: 60,
        });
        const tokRes = await ctx.http.postForm(
          tokenEndpoint,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: expiredAssertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            scope: "tools:read",
          },
          { useJar: false },
        );
        ctx.assert.tokenError(tokRes, 401, "invalid_client");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F19-03",
    name: "F19: Replayed jti on SDK client_assertion is rejected on second token request with 401 invalid_client",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-jti");
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const fixedJti = `replay-${crypto.randomUUID()}`;
        const assertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
          jti: fixedJti,
        });
        const form = {
          grant_type: "client_credentials",
          client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          client_assertion: assertion,
          authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
          scope: "tools:read",
        };
        const first = await ctx.http.postForm(tokenEndpoint, form, { useJar: false });
        ctx.assert.equal(first.status, 200, `first assertion use failed: ${first.text}`);

        const second = await ctx.http.postForm(tokenEndpoint, form, { useJar: false });
        ctx.assert.tokenError(second, 401, "invalid_client");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F19-04",
    name: "F19: Revoked grant rejected on @monaca/sdk exchangeAgentToken with 409 MONACA_GRANT_REVOKED",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-rev");
      try {
        const revRes = await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${setup.grantId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(revRes.status, 204);

        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const err = await ctx.assert.throwsAsync(async () => {
          await exchangeToken({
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
        });
        ctx.assert.includes(err.message, "MONACA_GRANT_REVOKED");

        const assertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
        });
        const rawRes = await ctx.http.postForm(
          tokenEndpoint,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            scope: "tools:read",
          },
          { useJar: false },
        );
        ctx.assert.problem(rawRes, 409, "MONACA_GRANT_REVOKED");
      } finally {
        await setup.cleanup();
      }
    },
  },
  {
    id: "T2-F19-05",
    name: "F19: Scope widening and resource mismatch on @monaca/sdk exchangeAgentToken fail with 400 invalid_scope",
    featureId: "F19",
    reqId: "R8-01",
    milestone: "M2",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not yet exported");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const setup = await setupAgentWithGrant(ctx, adminToken, "f19-wide", ["tools:read"]);
      try {
        const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
        const widenErr = await ctx.assert.throwsAsync(async () => {
          await exchangeToken({
            baseUrl: ctx.baseUrl,
            tenant: ctx.tenant,
            tokenEndpoint,
            clientId: setup.agentId,
            agentId: setup.agentId,
            grantId: setup.grantId,
            privateKey: setup.keyMaterial.privateKey,
            kid: setup.keyMaterial.kid,
            scope: ["tools:read", "tools:write"],
            scopes: ["tools:read", "tools:write"],
            resource: setup.resource,
          });
        });
        ctx.assert.includes(widenErr.message, "invalid_scope");

        const assertion = await signAssertion({
          clientId: setup.agentId,
          agentId: setup.agentId,
          tokenEndpoint,
          privateKey: setup.keyMaterial.privateKey,
          kid: setup.keyMaterial.kid,
        });
        const wrongResource = await ctx.http.postForm(
          tokenEndpoint,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: setup.grantId }]),
            scope: "tools:read",
            resource: `${ctx.baseUrl}/other-resource`,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(wrongResource, 400, "invalid_scope");
      } finally {
        await setup.cleanup();
      }
    },
  },
];
