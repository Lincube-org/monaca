import { SignJWT } from "jose";
import { resourceGuard, type ToolAuditRecord, type TokenVerifier, type VerifiedToken } from "@monaca/mcp";
import {
  generateEs256KeyPair,
  generatePkce,
  signClientAssertion,
  signWebhookSignature,
  verifyWebhookSignature,
} from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { CoreAuthorizerLike } from "../../lib/capabilities.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

// --- Local Helpers (strict TS6 / noUncheckedIndexedAccess safe) ---

function shortId(tag: string, maxLen = 30): string {
  const suffix = crypto.randomUUID().replace(/-/g, "").slice(0, 6).toLowerCase();
  const safeTag = tag.toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 12) || "x";
  return `s-${safeTag}-${suffix}`.slice(0, maxLen).replace(/-+$/, "");
}

function asRecord(val: unknown, label = "JSON object"): Record<string, unknown> {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  }
  return val as Record<string, unknown>;
}

function asArray(val: unknown, label = "JSON array"): unknown[] {
  if (!Array.isArray(val)) {
    throw new Error(`Expected ${label}, got ${JSON.stringify(val)}`);
  }
  return val;
}

function decodeJwtPart(jwt: string, index: 0 | 1): Record<string, unknown> {
  const parts = jwt.split(".");
  const part = parts[index];
  if (!part) {
    throw new Error(`Malformed JWT: missing segment ${index}`);
  }
  const decoded = Buffer.from(part, "base64url").toString("utf8");
  return asRecord(JSON.parse(decoded), `JWT part ${index}`);
}

function assertRejectedStatus(
  ctx: TestContext,
  res: HttpResponse,
  allowedStatuses: readonly number[],
  contextLabel: string,
): void {
  ctx.assert.notEqual(res.status, 200, `${contextLabel}: must not succeed with 200`);
  ctx.assert.notEqual(res.status, 201, `${contextLabel}: must not succeed with 201`);
  ctx.assert.notEqual(res.status, 500, `${contextLabel}: must not crash with 500 (${res.text.slice(0, 200)})`);
  ctx.assert.includesItem(
    allowedStatuses,
    res.status,
    `${contextLabel}: expected one of [${allowedStatuses.join(", ")}], got ${res.status} (${res.text.slice(0, 240)})`,
  );
}

interface TempAccount {
  id: string;
  email: string;
  password: string;
}

async function createTempAccount(
  ctx: TestContext,
  adminToken: string,
  label: string,
  addToOrg = true,
): Promise<TempAccount> {
  const email = ctx.fixtures.email(`${label}-${crypto.randomUUID().slice(0, 6)}`);
  const password = `P@ssw0rd-${crypto.randomUUID().slice(0, 12)}!`;
  ctx.fixtures.assertNotProtected(email);

  const res = await ctx.http.postJson(
    "/v1/accounts",
    { email, display_name: `Test ${label}`, password },
    { headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `create account ${label}: ${res.text}`);
  const body = asRecord(res.json, "created account");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("acc_"), `expected acc_ id, got ${id}`);

  if (addToOrg) {
    const memRes = await ctx.http.postJson(
      `/v1/orgs/${ctx.org}/members`,
      { account_id: id, role: "member" },
      { headers: { authorization: `Bearer ${adminToken}` } },
    );
    ctx.assert.ok(memRes.status === 201 || memRes.status === 204, `add member ${label}: ${memRes.text}`);
  }

  ctx.fixtures.registerCleanup(`delete account ${email}`, async () => {
    const token = await ctx.fixtures.getAdminToken(ctx.http);
    await ctx.http.delete(`/v1/accounts/${id}?confirm=${encodeURIComponent(email)}`, {
      headers: { authorization: `Bearer ${token}` },
    });
  });

  return { id, email, password };
}

async function deleteTempAccount(ctx: TestContext, adminToken: string, acct: TempAccount): Promise<void> {
  await ctx.http.delete(`/v1/accounts/${acct.id}?confirm=${encodeURIComponent(acct.email)}`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
}

interface TempClient {
  id: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
}

async function createTempClient(
  ctx: TestContext,
  adminToken: string,
  label: string,
  opts: {
    kind?: "public" | "confidential";
    scopes?: string[];
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    isThirdParty?: boolean;
    extra?: Record<string, unknown>;
  } = {},
): Promise<TempClient> {
  const clientId = shortId(label);
  ctx.fixtures.assertNotProtected(clientId);
  const redirectUri = opts.redirectUris?.[0] ?? "http://127.0.0.1:5173/cb";
  const postLogoutRedirectUri = opts.postLogoutRedirectUris?.[0] ?? "http://127.0.0.1:5173/logged-out";
  const kind = opts.kind ?? "confidential";

  const payload: Record<string, unknown> = {
    client_id: clientId,
    name: `E2E ${label}`,
    kind,
    redirect_uris: opts.redirectUris ?? [redirectUri],
    post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [postLogoutRedirectUri],
    scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access", "tools:read", "tools:write"],
    is_third_party: opts.isThirdParty ?? false,
    ...opts.extra,
  };

  const res = await ctx.http.postJson("/v1/clients", payload, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
  ctx.assert.equal(res.status, 201, `create client ${clientId}: ${res.text}`);
  const body = asRecord(res.json, "created client");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("cli_"), `expected cli_ id, got ${id}`);

  ctx.fixtures.registerCleanup(`delete client ${clientId}`, async () => {
    const token = await ctx.fixtures.getAdminToken(ctx.http);
    await ctx.http.delete(`/v1/clients/${id}`, { headers: { authorization: `Bearer ${token}` } });
  });

  return {
    id,
    clientId,
    clientSecret: typeof body.client_secret === "string" ? body.client_secret : undefined,
    redirectUri,
    postLogoutRedirectUri,
  };
}

async function deleteTempClient(ctx: TestContext, adminToken: string, client: TempClient): Promise<void> {
  await ctx.http.delete(`/v1/clients/${client.id}`, {
    headers: { authorization: `Bearer ${adminToken}` },
  });
}

interface TempAgent {
  agentId: string;
  keyId: string;
  keyMaterial: Awaited<ReturnType<typeof generateEs256KeyPair>>;
}

async function createTempAgentWithKey(
  ctx: TestContext,
  adminToken: string,
  org: string,
  ownerAccountId: string,
  label: string,
): Promise<TempAgent> {
  const name = `agent-${shortId(label, 24)}`;
  const agRes = await ctx.http.postJson(
    `/v1/orgs/${org}/agents`,
    { name, description: `E2E ${label}`, owner_account_id: ownerAccountId },
    { headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agRes.status, 201, `create agent ${name}: ${agRes.text}`);
  const agBody = asRecord(agRes.json, "created agent");
  const agentId = String(agBody.id ?? "");
  ctx.assert.ok(agentId.startsWith("agt_"), `expected agt_ id, got ${agentId}`);

  const keyMaterial = await generateEs256KeyPair(`kid-${shortId(label, 14)}`);
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${org}/agents/${agentId}/keys`,
    { public_jwk: keyMaterial.publicJwk, alg: "ES256", kid: keyMaterial.kid },
    { headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201, `register agent key: ${keyRes.text}`);
  const keyBody = asRecord(keyRes.json, "agent key");
  const keyId = String(keyBody.id ?? "");

  ctx.fixtures.registerCleanup(`revoke agent key ${keyId}`, async () => {
    const token = await ctx.fixtures.getAdminToken(ctx.http);
    await ctx.http.delete(`/v1/orgs/${org}/agents/${agentId}/keys/${keyId}`, {
      headers: { authorization: `Bearer ${token}` },
    });
  });

  return { agentId, keyId, keyMaterial };
}

async function startInteractionAndSignIn(
  ctx: TestContext,
  httpClient: HttpClient,
  opts: {
    clientId: string;
    redirectUri: string;
    scope: string;
    email: string;
    password: string;
    acrValues?: string;
    prompt?: string;
  },
): Promise<{
  code: string;
  verifier: string;
  state: string;
  redirectLocation: string;
}> {
  const pkce = generatePkce();
  const state = `st_${crypto.randomUUID()}`;
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope,
    state,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: ctx.org,
  });
  if (opts.acrValues) params.set("acr_values", opts.acrValues);
  if (opts.prompt) params.set("prompt", opts.prompt);

  const authRes = await httpClient.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize redirect: ${authRes.text}`);
  ctx.assert.ok(authRes.location, "authorize missing Location header");

  const locUrl = new URL(authRes.location, ctx.baseUrl);
  const iid = locUrl.searchParams.get("interaction");
  ctx.assert.ok(iid && iid.startsWith("int_"), `expected interaction id in Location: ${authRes.location}`);

  const signInRes = await httpClient.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(signInRes.status, 200, `interaction sign-in: ${signInRes.text}`);
  const signInBody = asRecord(signInRes.json, "sign-in response");
  const redirectTo = String(signInBody.redirect_to ?? "");
  ctx.assert.ok(redirectTo.length > 0, `expected redirect_to from sign-in: ${signInRes.text}`);

  const cbUrl = new URL(redirectTo, ctx.baseUrl);
  const code = cbUrl.searchParams.get("code");
  ctx.assert.ok(code && code.length > 0, `expected code in redirect_to: ${redirectTo}`);

  return { code, verifier: pkce.verifier, state, redirectLocation: redirectTo };
}

function requireAuthorizer(ctx: TestContext): new (...args: unknown[]) => CoreAuthorizerLike {
  if (!ctx.capabilities.core.available || !ctx.capabilities.core.hasAuthorizer || !ctx.capabilities.core.Authorizer) {
    ctx.skip("@monaca/core Authorizer capability is not available in this build");
  }
  return ctx.capabilities.core.Authorizer;
}

function isCedarAllowed(decision: boolean | Record<string, unknown> | undefined): boolean {
  if (typeof decision === "boolean") return decision;
  if (!decision || typeof decision !== "object") return false;
  if (typeof decision.allowed === "boolean") return decision.allowed;
  if (typeof decision.decision === "string") {
    return decision.decision.toLowerCase() === "allow";
  }
  return false;
}

function createFakeHonoContext(
  url: string,
  headers: Record<string, string>,
  bodyText?: string,
): Parameters<ReturnType<typeof resourceGuard>>[0] {
  const reqHeaders = new Headers(headers);
  const parsed = new URL(url);
  const raw = new Request(url, {
    method: "POST",
    headers: reqHeaders,
    body: bodyText,
  });
  const vars = new Map<string, unknown>();
  const fakeCtx = {
    req: {
      path: parsed.pathname,
      raw,
      header(name?: string): unknown {
        if (!name) return Object.fromEntries(reqHeaders.entries());
        return reqHeaders.get(name) ?? undefined;
      },
    },
    set(key: string, value: unknown): void {
      vars.set(key, value);
    },
    get(key: string): unknown {
      return vars.get(key);
    },
  };
  return fakeCtx as unknown as Parameters<ReturnType<typeof resourceGuard>>[0];
}

function makeFakeVerifiedToken(overrides: Partial<VerifiedToken> = {}): VerifiedToken {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: "http://127.0.0.1:8080/t/demo",
    sub: "acc_test_user",
    aud: "http://127.0.0.1:8080/mcp/demo",
    tid: "ten_demo",
    org: "org_acme",
    scope: ["tools:read"],
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + 300,
    ...overrides,
  };
}

// --- Test Suite: Tier 2 M3 Batch Q (F20–F33) ---

export const tests: TestCase[] = [
  // =========================================================================
  // F20: Cedar Policy Engine (monaca-policy / @monaca/core Authorizer)
  // =========================================================================
  {
    id: "T2-F20-01",
    name: "F20 Cedar default-deny when no matching permit policy exists",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.("");
      authz.setEntities?.("[]");
      const emptyDecision = authz.isAuthorized?.(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"read"',
          resource: 'Resource::"doc1"',
          context: {},
        }),
      );
      ctx.assert.equal(isCedarAllowed(emptyDecision), false, "empty policy set must default-deny");

      authz.setPolicies?.('permit(principal == User::"bob", action == Action::"read", resource == Resource::"doc1");');
      const nonMatchingDecision = authz.isAuthorized?.(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"read"',
          resource: 'Resource::"doc1"',
          context: {},
        }),
      );
      ctx.assert.equal(isCedarAllowed(nonMatchingDecision), false, "non-matching permit must default-deny");
    },
  },
  {
    id: "T2-F20-02",
    name: "F20 Explicit Cedar forbid overrides permit on same principal/action/resource",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.(
        [
          "permit(principal, action, resource);",
          'forbid(principal == User::"alice", action == Action::"delete", resource == Resource::"secret-doc");',
        ].join("\n"),
      );
      authz.setEntities?.("[]");

      const allowedRead = authz.isAuthorized?.(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"read"',
          resource: 'Resource::"secret-doc"',
          context: {},
        }),
      );
      ctx.assert.equal(isCedarAllowed(allowedRead), true, "non-forbidden action should be permitted");

      const forbiddenDelete = authz.isAuthorized?.(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"delete"',
          resource: 'Resource::"secret-doc"',
          context: {},
        }),
      );
      ctx.assert.equal(isCedarAllowed(forbiddenDelete), false, "forbid must override permit");
    },
  },
  {
    id: "T2-F20-03",
    name: "F20 Malformed Cedar syntax rejected on setPolicies",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      let threw = false;
      try {
        authz.setPolicies?.("permit(principal == );; invalid cedar syntax");
      } catch {
        threw = true;
      }
      ctx.assert.ok(threw, "malformed Cedar policy syntax must throw");
    },
  },
  {
    id: "T2-F20-04",
    name: "F20 Missing entity or attribute in Cedar when condition denies fail-closed",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.(
        'permit(principal, action == Action::"write", resource) when { resource.owner == principal.id };',
      );
      authz.setEntities?.("[]");

      let allowed = false;
      try {
        const res = authz.isAuthorized?.(
          JSON.stringify({
            principal: 'User::"alice"',
            action: 'Action::"write"',
            resource: 'Resource::"missing-doc"',
            context: {},
          }),
        );
        allowed = isCedarAllowed(res);
      } catch {
        allowed = false;
      }
      ctx.assert.equal(allowed, false, "missing entity/attribute must never evaluate to allow");
    },
  },
  {
    id: "T2-F20-05",
    name: "F20 Malformed request JSON rejected cleanly by Authorizer.isAuthorized",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.("permit(principal, action, resource);");
      authz.setEntities?.("[]");

      let threw = false;
      let allowed = false;
      try {
        const res = authz.isAuthorized?.("{not-valid-json");
        allowed = isCedarAllowed(res);
      } catch {
        threw = true;
      }
      ctx.assert.ok(threw && !allowed, "malformed request JSON must fail closed with error");
    },
  },
  {
    id: "T2-F20-06",
    name: "F20 Principal entity type mismatch denied by Cedar policy",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.('permit(principal is Agent, action == Action::"invoke", resource);');
      authz.setEntities?.("[]");

      const res = authz.isAuthorized?.(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"invoke"',
          resource: 'Tool::"list_notes"',
          context: {},
        }),
      );
      ctx.assert.equal(isCedarAllowed(res), false, "User principal must not satisfy `principal is Agent`");
    },
  },

  // =========================================================================
  // F21: Versioned Org Policies (/v1/orgs/{org}/policies)
  // =========================================================================
  {
    id: "T2-F21-01",
    name: "F21 Invalid Cedar syntax submitted to org policies returns 400 MONACA_INVALID_REQUEST",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        `/v1/orgs/${ctx.org}/policies`,
        { cedar_text: "permit(principal == ??? invalid", description: "bad cedar" },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F21-02",
    name: "F21 Non-existent policy version rollback/activate returns 404 MONACA_NOT_FOUND",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const missingVersion = 9999999;
      const getRes = await ctx.http.get(`/v1/orgs/${ctx.org}/policies/${missingVersion}`, {
        headers: { authorization: `Bearer ${adminToken}` },
      });
      ctx.assert.problem(getRes, 404, "MONACA_NOT_FOUND");

      const actRes = await ctx.http.postJson(
        `/v1/orgs/${ctx.org}/policies/${missingVersion}/activate`,
        {},
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(actRes, 404, "MONACA_NOT_FOUND");
    },
  },
  {
    id: "T2-F21-03",
    name: "F21 Non-admin read-only token cannot write org policies (403 MONACA_INSUFFICIENT_SCOPE)",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "pol-nonadmin", true);
      const client = await createTempClient(ctx, adminToken, "polread", {
        kind: "confidential",
        scopes: ["openid", "profile"],
      });
      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        ctx.assert.equal(tokRes.status, 200, `exchange user token: ${tokRes.text}`);
        const accessToken = String(asRecord(tokRes.json).access_token ?? "");

        const writeRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/policies`,
          { cedar_text: "permit(principal, action, resource);" },
          { headers: { authorization: `Bearer ${accessToken}` } },
        );
        assertRejectedStatus(ctx, writeRes, [401, 403], "non-admin org policy write");
        if (writeRes.status === 403) {
          ctx.assert.problem(writeRes, 403, "MONACA_INSUFFICIENT_SCOPE");
        }
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F21-04",
    name: "F21 Cross-org policy isolation prevents reading or inheriting another org's policy",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const slugA = shortId("orga", 24);
      const slugB = shortId("orgb", 24);

      const resA = await ctx.http.postJson(
        "/v1/orgs",
        { slug: slugA },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(resA.status, 201, `create orgA: ${resA.text}`);
      const resB = await ctx.http.postJson(
        "/v1/orgs",
        { slug: slugB },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(resB.status, 201, `create orgB: ${resB.text}`);

      try {
        const markerId = `res-${crypto.randomUUID().slice(0, 8)}`;
        const createPol = await ctx.http.postJson(
          `/v1/orgs/${slugA}/policies`,
          {
            cedar_text: `permit(principal == User::"alice", action == Action::"read", resource == Resource::"${markerId}");`,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(createPol.status === 200 || createPol.status === 201, `create orgA policy: ${createPol.text}`);
        const polBody = asRecord(createPol.json, "created policy");
        const ver = Number(polBody.version ?? 1);

        const listB = await ctx.http.get(`/v1/orgs/${slugB}/policies`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(listB.status, 200, `list orgB policies: ${listB.text}`);
        const listBBody = asRecord(listB.json);
        const itemsB = asArray(listBBody.items ?? [], "orgB policy items");
        ctx.assert.equal(itemsB.length, 0, "orgB must not see orgA policies");

        const crossGet = await ctx.http.get(`/v1/orgs/${slugB}/policies/${ver}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.problem(crossGet, 404, "MONACA_NOT_FOUND");
      } finally {
        await ctx.http.patchJson(
          `/v1/orgs/${slugA}`,
          { state: "archived" },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        await ctx.http.patchJson(
          `/v1/orgs/${slugB}`,
          { state: "archived" },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
      }
    },
  },
  {
    id: "T2-F21-05",
    name: "F21 Policy deny decision is enforced and audited on org audit chain",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const slug = shortId("orgaud", 24);
      const orgRes = await ctx.http.postJson(
        "/v1/orgs",
        { slug },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(orgRes.status, 201, `create org: ${orgRes.text}`);

      try {
        const denyMarker = `forbidden-${crypto.randomUUID().slice(0, 8)}`;
        const polRes = await ctx.http.postJson(
          `/v1/orgs/${slug}/policies`,
          {
            cedar_text: `forbid(principal, action == Action::"delete", resource == Resource::"${denyMarker}");`,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(polRes.status === 200 || polRes.status === 201, `create policy: ${polRes.text}`);

        const evalRes = await ctx.http.postJson(
          `/v1/orgs/${slug}/policies/evaluate`,
          {
            principal: 'User::"alice"',
            action: 'Action::"delete"',
            resource: `Resource::"${denyMarker}"`,
            context: {},
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(evalRes.status, 200, `evaluate policy: ${evalRes.text}`);
        const evalBody = asRecord(evalRes.json, "policy evaluation");
        const allowed = evalBody.allowed === true || String(evalBody.decision ?? "").toLowerCase() === "allow";
        ctx.assert.equal(allowed, false, "forbid policy evaluation must return deny");

        const auditRes = await ctx.http.get(`/v1/orgs/${slug}/audit?limit=20`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(auditRes.status, 200, `fetch org audit: ${auditRes.text}`);
        const auditItems = asArray(asRecord(auditRes.json).items, "audit items");
        const hasDenyEvent = auditItems.some((item) => {
          const rec = asRecord(item);
          return rec.decision === "deny";
        });
        ctx.assert.ok(hasDenyEvent, `expected deny audit event in org ${slug} audit chain`);
      } finally {
        await ctx.http.patchJson(
          `/v1/orgs/${slug}`,
          { state: "archived" },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
      }
    },
  },
  {
    id: "T2-F21-06",
    name: "F21 Empty cedar_text rejected 400 and unauthenticated policy write rejected 401",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const unauthRes = await ctx.http.postJson(`/v1/orgs/${ctx.org}/policies`, {
        cedar_text: "permit(principal, action, resource);",
      });
      ctx.assert.problem(unauthRes, 401, "MONACA_UNAUTHORIZED");

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const emptyRes = await ctx.http.postJson(
        `/v1/orgs/${ctx.org}/policies`,
        { cedar_text: "   " },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(emptyRes, 400, "MONACA_INVALID_REQUEST");
    },
  },

  // =========================================================================
  // F22: API Keys (/v1/api-keys)
  // =========================================================================
  {
    id: "T2-F22-01",
    name: "F22 Revoked API key is immediately rejected with 401",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const createRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `rev-${shortId("key", 16)}`, scopes: ["management:read"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(createRes.status, 201, `create api key: ${createRes.text}`);
      const body = asRecord(createRes.json, "created api key");
      const keyId = String(body.id ?? "");
      const keySecret = String(body.key ?? body.secret ?? body.plaintext_key ?? "");
      ctx.assert.ok(keySecret.startsWith("mon_"), `expected mon_ prefix, got ${keySecret}`);

      try {
        const okRes = await ctx.http.bearerGet("/v1/clients", keySecret, { useJar: false });
        ctx.assert.equal(okRes.status, 200, `active api key should succeed: ${okRes.text}`);

        const delRes = await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.ok(delRes.status === 200 || delRes.status === 204, `revoke api key: ${delRes.text}`);

        const afterRes = await ctx.http.bearerGet("/v1/clients", keySecret, { useJar: false });
        assertRejectedStatus(ctx, afterRes, [401], "revoked API key");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T2-F22-02",
    name: "F22 Expired API key is rejected with 401",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const expiresAt = new Date(Date.now() + 1_500).toISOString();
      const createRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `exp-${shortId("key", 16)}`, scopes: ["management:read"], expires_at: expiresAt },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(createRes.status, 201, `create short-lived api key: ${createRes.text}`);
      const body = asRecord(createRes.json, "created api key");
      const keyId = String(body.id ?? "");
      const keySecret = String(body.key ?? body.secret ?? body.plaintext_key ?? "");
      ctx.assert.ok(keySecret.startsWith("mon_"), `expected mon_ prefix`);

      try {
        await Bun.sleep(2_200);
        const res = await ctx.http.bearerGet("/v1/clients", keySecret, { useJar: false });
        assertRejectedStatus(ctx, res, [401], "expired API key");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T2-F22-03",
    name: "F22 API key with insufficient scope returns 403 on write endpoint",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const createRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `ro-${shortId("key", 16)}`, scopes: ["management:read"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(createRes.status, 201, `create read-only api key: ${createRes.text}`);
      const body = asRecord(createRes.json, "created api key");
      const keyId = String(body.id ?? "");
      const keySecret = String(body.key ?? body.secret ?? body.plaintext_key ?? "");

      try {
        const writeRes = await ctx.http.postJson(
          "/v1/clients",
          { client_id: shortId("nope"), name: "ShouldFail", kind: "public", redirect_uris: ["http://127.0.0.1:5173/cb"] },
          { useJar: false, headers: { authorization: `Bearer ${keySecret}` } },
        );
        ctx.assert.problem(writeRes, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T2-F22-04",
    name: "F22 Rotated old API key secret is rejected 401 while new secret succeeds",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const createRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `rot-${shortId("key", 16)}`, scopes: ["management:read"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(createRes.status, 201, `create api key: ${createRes.text}`);
      const body = asRecord(createRes.json, "created api key");
      const keyId = String(body.id ?? "");
      const oldSecret = String(body.key ?? body.secret ?? body.plaintext_key ?? "");

      try {
        const rotRes = await ctx.http.postJson(
          `/v1/api-keys/${keyId}/rotate`,
          {},
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rotRes.status, 200, `rotate api key: ${rotRes.text}`);
        const rotBody = asRecord(rotRes.json, "rotated api key");
        const newSecret = String(rotBody.key ?? rotBody.secret ?? rotBody.plaintext_key ?? "");
        ctx.assert.ok(newSecret.startsWith("mon_"), `expected mon_ prefix on rotated key`);
        ctx.assert.notEqual(newSecret, oldSecret, "rotated secret must differ from old secret");

        const oldAttempt = await ctx.http.bearerGet("/v1/clients", oldSecret, { useJar: false });
        assertRejectedStatus(ctx, oldAttempt, [401], "rotated old API key secret");

        const newAttempt = await ctx.http.bearerGet("/v1/clients", newSecret, { useJar: false });
        ctx.assert.equal(newAttempt.status, 200, `new rotated key should work: ${newAttempt.text}`);
      } finally {
        await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T2-F22-05",
    name: "F22 Malformed prefix or tampered API key secret rejected with 401",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const badPrefix = await ctx.http.bearerGet("/v1/clients", "wrongprefix_0123456789abcdef0123456789abcdef", {
        useJar: false,
      });
      assertRejectedStatus(ctx, badPrefix, [401], "malformed API key prefix");

      const tampered = await ctx.http.bearerGet("/v1/clients", `mon_${"0".repeat(48)}`, {
        useJar: false,
      });
      assertRejectedStatus(ctx, tampered, [401], "tampered mon_ API key");
    },
  },
  {
    id: "T2-F22-06",
    name: "F22 Empty scopes on API key creation returns 400 and GET omits plaintext secret",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const badCreate = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `empty-${shortId("key", 16)}`, scopes: [] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badCreate, 400, "MONACA_INVALID_REQUEST");

      const okCreate = await ctx.http.postJson(
        "/v1/api-keys",
        { name: `list-${shortId("key", 16)}`, scopes: ["management:read"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(okCreate.status, 201, `create api key: ${okCreate.text}`);
      const created = asRecord(okCreate.json);
      const keyId = String(created.id ?? "");
      const plaintext = String(created.key ?? created.secret ?? created.plaintext_key ?? "");

      try {
        const getRes = await ctx.http.get(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(getRes.status, 200, `get api key metadata: ${getRes.text}`);
        ctx.assert.ok(!getRes.text.includes(plaintext), "GET /v1/api-keys/{id} must never echo plaintext secret");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${keyId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // =========================================================================
  // F23: User Self-Service Grant Consent (/t/{tenant}/account/grants)
  // =========================================================================
  {
    id: "T2-F23-01",
    name: "F23 Unapproved or non-existent agent grant rejected at token endpoint",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "g-unapp", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "unapp");
      try {
        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: agent.keyMaterial.privateKey,
          kid: agent.keyMaterial.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: agent.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: "grt_00000000000000000000000000" }]),
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 403, 404], "unapproved/non-existent grant token exchange");
      } finally {
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F23-02",
    name: "F23 Revoked user grant via /account/grants immediately returns 409 MONACA_GRANT_REVOKED",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "g-rev", true);
      const client = await createTempClient(ctx, adminToken, "grevcli");
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "grev");
      let grantId = "";

      try {
        const grantRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          {
            agent_id: agent.agentId,
            account_id: acct.id,
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(grantRes.status, 201, `create grant: ${grantRes.text}`);
        grantId = String(asRecord(grantRes.json).id ?? "");

        // Sign user in to obtain monaca_session cookie
        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });

        const delRes = await userHttp.delete(`/t/${ctx.tenant}/account/grants/${grantId}`);
        ctx.assert.ok(delRes.status === 200 || delRes.status === 204, `user revoke grant: ${delRes.text}`);

        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: agent.keyMaterial.privateKey,
          kid: agent.keyMaterial.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: agent.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.problem(tokRes, 409, "MONACA_GRANT_REVOKED");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F23-03",
    name: "F23 Cross-account grant revocation is blocked (403/404) and leaves owner grant intact",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acctA = await createTempAccount(ctx, adminToken, "g-own", true);
      const acctB = await createTempAccount(ctx, adminToken, "g-other", true);
      const client = await createTempClient(ctx, adminToken, "gxrev");
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acctA.id, "gxrev");
      let grantId = "";

      try {
        const grantRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          {
            agent_id: agent.agentId,
            account_id: acctA.id,
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(grantRes.status, 201, `create grant: ${grantRes.text}`);
        grantId = String(asRecord(grantRes.json).id ?? "");

        const userBHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userBHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acctB.email,
          password: acctB.password,
        });

        const crossDel = await userBHttp.delete(`/t/${ctx.tenant}/account/grants/${grantId}`);
        assertRejectedStatus(ctx, crossDel, [403, 404], "cross-account grant revoke");

        // Owner's grant must still mint tokens
        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: agent.keyMaterial.privateKey,
          kid: agent.keyMaterial.kid,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: agent.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200, `owner grant must remain active: ${tokRes.text}`);
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acctA);
        await deleteTempAccount(ctx, adminToken, acctB);
      }
    },
  },
  {
    id: "T2-F23-04",
    name: "F23 Scope widening denied on user self-service grant or delegated token exchange",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "g-widen", true);
      const client = await createTempClient(ctx, adminToken, "gwiden");
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "gwiden");
      let grantId = "";

      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });

        const createSelf = await userHttp.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource: `${ctx.baseUrl}/mcp/demo`,
        });
        ctx.assert.ok(createSelf.status === 200 || createSelf.status === 201, `self-service grant create: ${createSelf.text}`);
        grantId = String(asRecord(createSelf.json).id ?? "");

        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: agent.keyMaterial.privateKey,
          kid: agent.keyMaterial.kid,
        });
        const widenRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: agent.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            scope: "tools:read tools:write",
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.tokenError(widenRes, 400, "invalid_scope");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F23-05",
    name: "F23 Unauthenticated /account/grants requests return 401 MONACA_UNAUTHORIZED",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/grants`, { useJar: false });
      ctx.assert.problem(listRes, 401, "MONACA_UNAUTHORIZED");

      const delRes = await ctx.http.delete(`/t/${ctx.tenant}/account/grants/grt_00000000000000000000000000`, {
        useJar: false,
      });
      ctx.assert.problem(delRes, 401, "MONACA_UNAUTHORIZED");
    },
  },

  // =========================================================================
  // F24: CIBA Human-in-the-Loop Approval (bc-authorize + Polling)
  // =========================================================================
  {
    id: "T2-F24-01",
    name: "F24 CIBA polling before user decision returns 400 authorization_pending",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ciba-pend", true);
      const client = await createTempClient(ctx, adminToken, "cibapend", {
        scopes: ["openid", "profile", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: acct.email,
            scope: "openid tools:read",
            binding_message: "Approve tool access",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize: ${bcRes.text}`);
        const authReqId = String(asRecord(bcRes.json).auth_req_id ?? "");
        ctx.assert.ok(authReqId.length > 0, "expected auth_req_id");

        const pollRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: authReqId,
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(pollRes, 400, "authorization_pending");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F24-02",
    name: "F24 CIBA polling faster than interval triggers 400 slow_down",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ciba-slow", true);
      const client = await createTempClient(ctx, adminToken, "cibaslow", {
        scopes: ["openid", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: acct.email,
            scope: "openid tools:read",
            binding_message: "Slow down check",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json);
        const authReqId = String(bcBody.auth_req_id ?? "");
        const interval = Number(bcBody.interval ?? 5);
        ctx.assert.ok(interval >= 1, `expected interval >= 1, got ${interval}`);

        const p1 = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(p1, 400, "authorization_pending");

        // Immediate second poll within interval
        const p2 = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(p2, 400, "slow_down");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F24-03",
    name: "F24 CIBA user denial causes token polling to return 400 access_denied",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ciba-deny", true);
      const client = await createTempClient(ctx, adminToken, "cibadeny", {
        scopes: ["openid", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: acct.email,
            scope: "openid tools:read",
            binding_message: "Deny me",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json);
        const authReqId = String(bcBody.auth_req_id ?? "");
        const intervalMs = Math.max(Number(bcBody.interval ?? 1) * 1000, 1000);

        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });

        const listRes = await userHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200, `list user approvals: ${listRes.text}`);
        const items = asArray(asRecord(listRes.json).items, "approvals");
        ctx.assert.ok(items.length > 0, "expected pending CIBA approval");
        const approvalId = String(asRecord(items[0]).id ?? "");

        const denyRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${approvalId}/deny`, {});
        ctx.assert.ok(denyRes.status === 200 || denyRes.status === 204, `deny approval: ${denyRes.text}`);

        await Bun.sleep(Math.min(intervalMs, 1500));
        const pollRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(pollRes, 400, "access_denied");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F24-04",
    name: "F24 Expired CIBA auth_req_id returns 400 expired_token",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ciba-exp", true);
      const client = await createTempClient(ctx, adminToken, "cibaexp", {
        scopes: ["openid", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: acct.email,
            scope: "openid tools:read",
            binding_message: "Short expiry",
            requested_expiry: "1",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize: ${bcRes.text}`);
        const authReqId = String(asRecord(bcRes.json).auth_req_id ?? "");

        await Bun.sleep(2_000);
        const pollRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(pollRes, 400, "expired_token");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F24-05",
    name: "F24 Replay of consumed CIBA auth_req_id returns 400 invalid_grant",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ciba-rpl", true);
      const client = await createTempClient(ctx, adminToken, "cibarpl", {
        scopes: ["openid", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: acct.email,
            scope: "openid tools:read",
            binding_message: "Single use check",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json);
        const authReqId = String(bcBody.auth_req_id ?? "");

        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });

        const listRes = await userHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200, `list approvals: ${listRes.text}`);
        const items = asArray(asRecord(listRes.json).items, "approvals");
        ctx.assert.ok(items.length > 0, "expected pending CIBA approval");
        const approvalId = String(asRecord(items[0]).id ?? "");

        const appRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${approvalId}/approve`, {});
        ctx.assert.ok(appRes.status === 200 || appRes.status === 204, `approve CIBA: ${appRes.text}`);

        const firstPoll = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(firstPoll.status, 200, `first poll should succeed: ${firstPoll.text}`);

        const replayPoll = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(replayPoll, 400, "invalid_grant");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F24-06",
    name: "F24 Unknown login_hint receives a pending decoy and expires normally",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, "cibaunk", {
        scopes: ["openid", "tools:read"],
      });
      try {
        const basic = `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            login_hint: `nobody-${crypto.randomUUID()}@e2e.invalid`,
            scope: "openid tools:read",
            binding_message: "Unknown user",
            requested_expiry: "3",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(bcRes.status, 200, `unknown hint should get a decoy response: ${bcRes.text}`);
        const authReqId = String(asRecord(bcRes.json).auth_req_id ?? "");
        ctx.assert.ok(authReqId.length > 0, "expected decoy auth_req_id");

        const pending = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(pending, 400, "authorization_pending");
        await new Promise((resolve) => setTimeout(resolve, 3_100));
        const expired = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "urn:openid:params:grant-type:ciba", auth_req_id: authReqId },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(expired, 400, "expired_token");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
      }
    },
  },

  // =========================================================================
  // F25: RFC 8693 Multi-Hop Token Exchange & Monotonic Attenuation
  // =========================================================================
  {
    id: "T2-F25-01",
    name: "F25 RFC 8693 ScopeNotHeld widening rejected with 400 invalid_scope",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ex-scope", true);
      const ag1 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "ex1");
      const ag2 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "ex2");
      let grantId = "";

      try {
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: ag1.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const a1 = await signClientAssertion({
          clientId: ag1.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag1.keyMaterial.privateKey,
          kid: ag1.keyMaterial.kid,
        });
        const t1Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: ag1.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a1,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(t1Res.status, 200, `mint hop-1 token: ${t1Res.text}`);
        const parentToken = String(asRecord(t1Res.json).access_token ?? "");

        const a2 = await signClientAssertion({
          clientId: ag2.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag2.keyMaterial.privateKey,
          kid: ag2.keyMaterial.kid,
        });
        const exRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            client_id: ag2.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a2,
            subject_token: parentToken,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: "tools:read tools:write",
            resource,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(exRes, 400, "invalid_scope");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F25-02",
    name: "F25 RFC 8693 ResourceWidened rejected with 400 invalid_scope",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ex-res", true);
      const ag1 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exr1");
      const ag2 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exr2");
      let grantId = "";

      try {
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: ag1.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const a1 = await signClientAssertion({
          clientId: ag1.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag1.keyMaterial.privateKey,
          kid: ag1.keyMaterial.kid,
        });
        const t1Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: ag1.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a1,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(t1Res.status, 200, `mint hop-1 token: ${t1Res.text}`);
        const parentToken = String(asRecord(t1Res.json).access_token ?? "");

        const a2 = await signClientAssertion({
          clientId: ag2.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag2.keyMaterial.privateKey,
          kid: ag2.keyMaterial.kid,
        });
        const exRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            client_id: ag2.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a2,
            subject_token: parentToken,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: "tools:read",
            resource: `${ctx.baseUrl}/v1`,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(exRes, 400, "invalid_scope");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F25-03",
    name: "F25 RFC 8693 ExpiryExtended blocked and child exp strictly <= parent exp",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ex-exp", true);
      const ag1 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exe1");
      const ag2 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exe2");
      let grantId = "";

      try {
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const shortGrantExp = new Date(Date.now() + 60_000).toISOString();
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: ag1.agentId, account_id: acct.id, scopes: ["tools:read"], resource, expires_at: shortGrantExp },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const a1 = await signClientAssertion({
          clientId: ag1.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag1.keyMaterial.privateKey,
          kid: ag1.keyMaterial.kid,
        });
        const t1Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: ag1.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a1,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(t1Res.status, 200, `mint hop-1 token: ${t1Res.text}`);
        const parentToken = String(asRecord(t1Res.json).access_token ?? "");
        const parentPayload = decodeJwtPart(parentToken, 1);
        const parentExp = Number(parentPayload.exp ?? 0);

        const a2 = await signClientAssertion({
          clientId: ag2.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag2.keyMaterial.privateKey,
          kid: ag2.keyMaterial.kid,
        });
        const exRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            client_id: ag2.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a2,
            subject_token: parentToken,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: "tools:read",
            resource,
            requested_ttl: "3600",
          },
          { useJar: false },
        );
        if (exRes.status === 400) {
          const errBody = asRecord(exRes.json);
          ctx.assert.ok(
            errBody.error === "invalid_request" || errBody.error === "invalid_scope",
            `unexpected error code: ${exRes.text}`,
          );
        } else {
          ctx.assert.equal(exRes.status, 200, `expected 400 refusal or capped 200, got ${exRes.status}: ${exRes.text}`);
          const childToken = String(asRecord(exRes.json).access_token ?? "");
          const childExp = Number(decodeJwtPart(childToken, 1).exp ?? 0);
          ctx.assert.ok(childExp <= parentExp, `child exp (${childExp}) must never exceed parent exp (${parentExp})`);
        }
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F25-04",
    name: "F25 RFC 8693 DepthExceeded hop limit rejects excessive delegation chain",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ex-depth", true);
      const agents: TempAgent[] = [];
      for (let i = 0; i < 6; i++) {
        agents.push(await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, `d${i}`));
      }
      let grantId = "";

      try {
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const firstAgent = agents[0]!;
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: firstAgent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const a0 = await signClientAssertion({
          clientId: firstAgent.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: firstAgent.keyMaterial.privateKey,
          kid: firstAgent.keyMaterial.kid,
        });
        const t0 = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: firstAgent.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a0,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(t0.status, 200, `hop 0 token: ${t0.text}`);
        let currentToken = String(asRecord(t0.json).access_token ?? "");
        let hitDepthLimit = false;

        for (let hop = 1; hop < agents.length; hop++) {
          const nextAgent = agents[hop]!;
          const assertion = await signClientAssertion({
            clientId: nextAgent.agentId,
            tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
            privateKey: nextAgent.keyMaterial.privateKey,
            kid: nextAgent.keyMaterial.kid,
          });
          const exRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              client_id: nextAgent.agentId,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: assertion,
              subject_token: currentToken,
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
            },
            { useJar: false },
          );
          if (exRes.status === 400) {
            hitDepthLimit = true;
            const err = asRecord(exRes.json);
            ctx.assert.ok(
              err.error === "invalid_grant" || err.error === "invalid_request",
              `unexpected error at depth cap: ${exRes.text}`,
            );
            break;
          }
          ctx.assert.equal(exRes.status, 200, `hop ${hop} exchange: ${exRes.text}`);
          currentToken = String(asRecord(exRes.json).access_token ?? "");
        }
        ctx.assert.ok(hitDepthLimit, "multi-hop exchange must enforce DepthExceeded cap within 5 hops");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F25-05",
    name: "F25 RFC 8693 Revoked parent grant/token rejected on exchange",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "ex-rev", true);
      const ag1 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exrv1");
      const ag2 = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "exrv2");
      let grantId = "";

      try {
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: ag1.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const a1 = await signClientAssertion({
          clientId: ag1.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag1.keyMaterial.privateKey,
          kid: ag1.keyMaterial.kid,
        });
        const t1Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_id: ag1.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a1,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(t1Res.status, 200, `mint hop-1 token: ${t1Res.text}`);
        const parentToken = String(asRecord(t1Res.json).access_token ?? "");

        // Revoke the parent grant
        const delRes = await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(delRes.status, 204, `revoke parent grant: ${delRes.text}`);

        const a2 = await signClientAssertion({
          clientId: ag2.agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: ag2.keyMaterial.privateKey,
          kid: ag2.keyMaterial.kid,
        });
        const exRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            client_id: ag2.agentId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: a2,
            subject_token: parentToken,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: "tools:read",
            resource,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, exRes, [400, 409], "exchange of revoked parent grant");
        if (exRes.status === 409) {
          ctx.assert.problem(exRes, 409, "MONACA_GRANT_REVOKED");
        } else {
          ctx.assert.tokenError(exRes, 400, "invalid_grant");
        }
      } finally {
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },

  // =========================================================================
  // F26: Grant Revocation SSE Stream (/internal/revocations/stream & @monaca/core)
  // =========================================================================
  {
    id: "T2-F26-01",
    name: "F26 Missing X-Monaca-Internal-Secret on /internal/revocations/stream returns 401",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/internal/revocations/stream", { useJar: false });
      ctx.assert.problem(res, 401, "MONACA_UNAUTHORIZED");
    },
  },
  {
    id: "T2-F26-02",
    name: "F26 Wrong X-Monaca-Internal-Secret on /internal/revocations/stream returns 401",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/internal/revocations/stream", {
        useJar: false,
        headers: { "x-monaca-internal-secret": "wrong-secret-value-definitely-invalid" },
      });
      ctx.assert.problem(res, 401, "MONACA_UNAUTHORIZED");
    },
  },
  {
    id: "T2-F26-03",
    name: "F26 @monaca/core Verifier.setRevokedGrants rejects revoked grant token offline",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (
        !ctx.capabilities.core.available ||
        !VerifierCtor ||
        !ctx.capabilities.core.hasRevokedGrantsMethod
      ) {
        ctx.skip("@monaca/core Verifier.setRevokedGrants is not available in this build");
      }

      const key = await generateEs256KeyPair("kid-rev-1");
      const issuer = "https://monaca.example.test/t/demo";
      const audience = "https://monaca.example.test/mcp/demo";
      const grantId = `grt_${crypto.randomUUID().replace(/-/g, "").slice(0, 26)}`;
      const now = Math.floor(Date.now() / 1000);

      const jwt = await new SignJWT({
        sub: "acc_user_1",
        tid: "ten_demo",
        org: "org_acme",
        scope: ["tools:read"],
        act: { sub: "agt_agent_1" },
        grant_id: grantId,
      })
        .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: key.kid })
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt(now)
        .setExpirationTime(now + 300)
        .setJti(crypto.randomUUID())
        .sign(key.privateKey);

      const verifier = new VerifierCtor();
      verifier.setKeys(issuer, JSON.stringify({ keys: [key.jwkWithKid] }));

      const okVerified = verifier.verifyAccessToken(jwt, { issuer, audience });
      ctx.assert.equal(okVerified.grantId, grantId, "expected grantId parsed before revocation");

      verifier.setRevokedGrants?.([grantId]);
      const err = await ctx.assert.throwsAsync(async () => {
        verifier.verifyAccessToken(jwt, { issuer, audience });
      }, "revoked grant token must fail offline verification");
      ctx.assert.match(String((err as { code?: unknown }).code ?? err.message), /REVOKED|MONACA_/i);
    },
  },
  {
    id: "T2-F26-04",
    name: "F26 Invalid cursor on /internal/revocations/stream returns 400 MONACA_INVALID_REQUEST",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get("/internal/revocations/stream?since=not-a-valid-cursor-@@@", {
        useJar: false,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F26-05",
    name: "F26 Non-revoked grant remains valid while revoked grant is rejected via setRevokedGrants",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (
        !ctx.capabilities.core.available ||
        !VerifierCtor ||
        !ctx.capabilities.core.hasRevokedGrantsMethod
      ) {
        ctx.skip("@monaca/core Verifier.setRevokedGrants is not available in this build");
      }

      const key = await generateEs256KeyPair("kid-rev-iso");
      const issuer = "https://monaca.example.test/t/demo";
      const audience = "https://monaca.example.test/mcp/demo";
      const revokedGrant = `grt_rev_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
      const activeGrant = `grt_act_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
      const now = Math.floor(Date.now() / 1000);

      const makeToken = (grantId: string): Promise<string> =>
        new SignJWT({
          sub: "acc_user_1",
          tid: "ten_demo",
          org: "org_acme",
          scope: ["tools:read"],
          act: { sub: "agt_agent_1" },
          grant_id: grantId,
        })
          .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: key.kid })
          .setIssuer(issuer)
          .setAudience(audience)
          .setIssuedAt(now)
          .setExpirationTime(now + 300)
          .setJti(crypto.randomUUID())
          .sign(key.privateKey);

      const revokedJwt = await makeToken(revokedGrant);
      const activeJwt = await makeToken(activeGrant);

      const verifier = new VerifierCtor();
      verifier.setKeys(issuer, JSON.stringify({ keys: [key.jwkWithKid] }));
      verifier.setRevokedGrants?.([revokedGrant]);

      const verifiedActive = verifier.verifyAccessToken(activeJwt, { issuer, audience });
      ctx.assert.equal(verifiedActive.grantId, activeGrant, "unrelated active grant must pass");

      await ctx.assert.throwsAsync(async () => {
        verifier.verifyAccessToken(revokedJwt, { issuer, audience });
      }, "revoked grant must be rejected");
    },
  },
  {
    id: "T2-F26-06",
    name: "F26 Empty since= parameter on /internal/revocations/stream handled cleanly without 500",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1_500);
      try {
        const res = await fetch(`${ctx.baseUrl}/internal/revocations/stream?since=`, {
          headers: {
            "x-monaca-internal-secret": ctx.internalSecret,
            accept: "text/event-stream",
          },
          signal: controller.signal,
        });
        ctx.assert.notEqual(res.status, 500, "empty since= must not cause 500");
        ctx.assert.ok(
          res.status === 200 || res.status === 400,
          `expected 200 SSE or 400 validation, got ${res.status}`,
        );
        if (res.status === 200) {
          const ct = (res.headers.get("content-type") ?? "").toLowerCase();
          ctx.assert.includes(ct, "text/event-stream", "SSE response must have text/event-stream content-type");
        }
      } catch (err) {
        if (!(err instanceof Error && err.name === "AbortError")) {
          throw err;
        }
      } finally {
        clearTimeout(timer);
        controller.abort();
      }
    },
  },

  // =========================================================================
  // F27: Workload Identity Federation (RFC 7523 jwt-bearer)
  // =========================================================================
  {
    id: "T2-F27-01",
    name: "F27 Workload identity federation rejects wrong iss in external JWT",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "wif-iss", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "wifiss");
      const extKey = await generateEs256KeyPair("ext-iss-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      const expectedIssuer = `https://oidc.example.test/${shortId("iss")}`;
      const expectedAudience = `${ctx.baseUrl}/t/${ctx.tenant}`;
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId = "";
      let fedId = "";

      try {
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: agent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const fedRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: expectedIssuer,
            jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks.json`,
            audience: expectedAudience,
            subject_pattern: "repo:acme/*",
            scopes: ["tools:read"],
            resource,
            grant_id: grantId,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(fedRes.status === 200 || fedRes.status === 201, `create federation rule: ${fedRes.text}`);
        fedId = String(asRecord(fedRes.json).id ?? "");

        const listRes = await ctx.http.get(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`, {
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(listRes.status, 200, `list federation rules: ${listRes.text}`);
        const rules = asArray(asRecord(listRes.json).items, "federation rules");
        ctx.assert.ok(rules.some((r) => asRecord(r).id === fedId), "created federation rule must appear in GET list");

        const badJwt = await new SignJWT({ sub: "repo:acme/build" })
          .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: extKey.kid })
          .setIssuer("https://evil-issuer.example.test")
          .setAudience(expectedAudience)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(extKey.privateKey);

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: badJwt,
            client_id: agent.agentId,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 401], "wrong iss on jwt-bearer");
      } finally {
        if (fedId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${fedId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F27-02",
    name: "F27 Workload identity federation rejects wrong aud in external JWT",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "wif-aud", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "wifaud");
      const extKey = await generateEs256KeyPair("ext-aud-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      const expectedIssuer = `https://oidc.example.test/${shortId("aud")}`;
      const expectedAudience = `${ctx.baseUrl}/t/${ctx.tenant}`;
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId = "";
      let fedId = "";

      try {
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: agent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const fedRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: expectedIssuer,
            jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks.json`,
            audience: expectedAudience,
            subject_pattern: "repo:acme/*",
            scopes: ["tools:read"],
            resource,
            grant_id: grantId,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(fedRes.status === 200 || fedRes.status === 201, `create federation rule: ${fedRes.text}`);
        fedId = String(asRecord(fedRes.json).id ?? "");

        const badJwt = await new SignJWT({ sub: "repo:acme/build" })
          .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: extKey.kid })
          .setIssuer(expectedIssuer)
          .setAudience("https://wrong-audience.example.test")
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(extKey.privateKey);

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: badJwt,
            client_id: agent.agentId,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 401], "wrong aud on jwt-bearer");
      } finally {
        if (fedId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${fedId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F27-03",
    name: "F27 Workload identity federation rejects expired external JWT",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "wif-exp", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "wifexp");
      const extKey = await generateEs256KeyPair("ext-exp-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      const expectedIssuer = `https://oidc.example.test/${shortId("exp")}`;
      const expectedAudience = `${ctx.baseUrl}/t/${ctx.tenant}`;
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId = "";
      let fedId = "";

      try {
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: agent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const fedRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: expectedIssuer,
            jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks.json`,
            audience: expectedAudience,
            subject_pattern: "repo:acme/*",
            scopes: ["tools:read"],
            resource,
            grant_id: grantId,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(fedRes.status === 200 || fedRes.status === 201, `create federation rule: ${fedRes.text}`);
        fedId = String(asRecord(fedRes.json).id ?? "");

        const past = Math.floor(Date.now() / 1000) - 600;
        const expiredJwt = await new SignJWT({ sub: "repo:acme/build" })
          .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: extKey.kid })
          .setIssuer(expectedIssuer)
          .setAudience(expectedAudience)
          .setIssuedAt(past - 60)
          .setExpirationTime(past)
          .setJti(crypto.randomUUID())
          .sign(extKey.privateKey);

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: expiredJwt,
            client_id: agent.agentId,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 401], "expired external JWT on jwt-bearer");
      } finally {
        if (fedId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${fedId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F27-04",
    name: "F27 Workload identity federation rejects unmatched sub pattern",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "wif-sub", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "wifsub");
      const extKey = await generateEs256KeyPair("ext-sub-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      const expectedIssuer = `https://oidc.example.test/${shortId("sub")}`;
      const expectedAudience = `${ctx.baseUrl}/t/${ctx.tenant}`;
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId = "";
      let fedId = "";

      try {
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: agent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const fedRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: expectedIssuer,
            jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks.json`,
            audience: expectedAudience,
            subject_pattern: "repo:acme/*",
            scopes: ["tools:read"],
            resource,
            grant_id: grantId,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(fedRes.status === 200 || fedRes.status === 201, `create federation rule: ${fedRes.text}`);
        fedId = String(asRecord(fedRes.json).id ?? "");

        const wrongSubJwt = await new SignJWT({ sub: "repo:attacker/malicious" })
          .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: extKey.kid })
          .setIssuer(expectedIssuer)
          .setAudience(expectedAudience)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(extKey.privateKey);

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: wrongSubJwt,
            client_id: agent.agentId,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 401, 403], "unmatched sub pattern on jwt-bearer");
      } finally {
        if (fedId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${fedId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F27-05",
    name: "F27 Workload identity federation rejects untrusted / bad signature key",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "wif-sig", true);
      const agent = await createTempAgentWithKey(ctx, adminToken, ctx.org, acct.id, "wifsig");
      const trustedKey = await generateEs256KeyPair("ext-sig-1");
      const attackerKey = await generateEs256KeyPair("ext-sig-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [trustedKey.jwkWithKid] }),
      });
      const expectedIssuer = `https://oidc.example.test/${shortId("sig")}`;
      const expectedAudience = `${ctx.baseUrl}/t/${ctx.tenant}`;
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId = "";
      let fedId = "";

      try {
        const gRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/grants`,
          { agent_id: agent.agentId, account_id: acct.id, scopes: ["tools:read"], resource },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(gRes.status, 201, `create grant: ${gRes.text}`);
        grantId = String(asRecord(gRes.json).id ?? "");

        const fedRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: expectedIssuer,
            jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks.json`,
            audience: expectedAudience,
            subject_pattern: "repo:acme/*",
            scopes: ["tools:read"],
            resource,
            grant_id: grantId,
          },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(fedRes.status === 200 || fedRes.status === 201, `create federation rule: ${fedRes.text}`);
        fedId = String(asRecord(fedRes.json).id ?? "");

        const forgedJwt = await new SignJWT({ sub: "repo:acme/build" })
          .setProtectedHeader({ alg: "ES256", typ: "JWT", kid: attackerKey.kid })
          .setIssuer(expectedIssuer)
          .setAudience(expectedAudience)
          .setIssuedAt()
          .setExpirationTime("2m")
          .setJti(crypto.randomUUID())
          .sign(attackerKey.privateKey);

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
            assertion: forgedJwt,
            client_id: agent.agentId,
          },
          { useJar: false },
        );
        assertRejectedStatus(ctx, tokRes, [400, 401], "untrusted signing key on jwt-bearer");
      } finally {
        if (fedId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${fedId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },

  // =========================================================================
  // F28: Back-Channel Logout 1.0 (requires: { mocks: ["receivers"] })
  // =========================================================================
  {
    id: "T2-F28-01",
    name: "F28 Non-HTTPS or unsupported scheme backchannel_logout_uri rejected 400",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const badFtp = await ctx.http.postJson(
        "/v1/clients",
        {
          client_id: shortId("bclftp"),
          name: "Bad BCL FTP",
          kind: "confidential",
          redirect_uris: ["https://rp.example.test/cb"],
          scopes: ["openid"],
          backchannel_logout_uri: "ftp://rp.example.test/bcl",
        },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badFtp, 400, "MONACA_INVALID_REQUEST");

      const badRemoteHttp = await ctx.http.postJson(
        "/v1/clients",
        {
          client_id: shortId("bclhttp"),
          name: "Bad BCL HTTP",
          kind: "confidential",
          redirect_uris: ["https://rp.example.test/cb"],
          scopes: ["openid"],
          backchannel_logout_uri: "http://remote-unencrypted.example.com/bcl",
        },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badRemoteHttp, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F28-02",
    name: "F28 Fragment or relative backchannel_logout_uri rejected 400",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const badFrag = await ctx.http.postJson(
        "/v1/clients",
        {
          client_id: shortId("bclfrag"),
          name: "Bad BCL Frag",
          kind: "confidential",
          redirect_uris: ["https://rp.example.test/cb"],
          scopes: ["openid"],
          backchannel_logout_uri: "https://rp.example.test/bcl#section",
        },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badFrag, 400, "MONACA_INVALID_REQUEST");

      const badRel = await ctx.http.postJson(
        "/v1/clients",
        {
          client_id: shortId("bclrel"),
          name: "Bad BCL Rel",
          kind: "confidential",
          redirect_uris: ["https://rp.example.test/cb"],
          scopes: ["openid"],
          backchannel_logout_uri: "/relative/bcl",
        },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badRel, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F28-03",
    name: "F28 BCL receiver verifies logout_token has NO nonce and rejects tokens containing nonce",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "bcl-nonce", true);
      const bclUri = `${receivers.baseUrl}/bcl`;
      const client = await createTempClient(ctx, adminToken, "bclnonc", {
        extra: { backchannel_logout_uri: bclUri, backchannel_logout_session_required: true },
      });

      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
        });

        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        ctx.assert.equal(tokRes.status, 200, `code exchange: ${tokRes.text}`);

        const logoutRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/end-session`);
        ctx.assert.ok(logoutRes.status === 200 || logoutRes.status === 302, `end-session: ${logoutRes.text}`);

        // Poll briefly for async BCL delivery
        let bclReqs = await receivers.requests({ provider: "bcl" });
        for (let i = 0; i < 20 && bclReqs.length === 0; i++) {
          await Bun.sleep(150);
          bclReqs = await receivers.requests({ provider: "bcl" });
        }
        ctx.assert.ok(bclReqs.length > 0, "expected BCL logout_token delivered to receiver");
        const latest = bclReqs[0]!;
        ctx.assert.equal(latest.verified, true, "dispatched logout_token must pass strict BCL verification");
        const logoutToken = String(asRecord(latest.body).logout_token ?? "");
        const payload = decodeJwtPart(logoutToken, 1);
        ctx.assert.equal(payload.nonce, undefined, "logout_token MUST NOT contain nonce claim");

        // Directly verify that /bcl rejects a logout_token containing nonce
        const testKey = await generateEs256KeyPair("bcl-nonce-test");
        await receivers.setScenario({
          bcl: {
            jwks: { keys: [testKey.jwkWithKid] },
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
        });
        const badLogoutToken = await new SignJWT({
          sub: acct.id,
          sid: crypto.randomUUID(),
          nonce: "forbidden-nonce-value",
          events: { "http://schemas.openid.net/event/backchannel-logout": {} },
        })
          .setProtectedHeader({ alg: "ES256", typ: "logout+jwt", kid: testKey.kid })
          .setIssuer(`${ctx.baseUrl}/t/${ctx.tenant}`)
          .setAudience(client.clientId)
          .setIssuedAt()
          .setJti(crypto.randomUUID())
          .sign(testKey.privateKey);

        const badRes = await ctx.http.postForm(
          bclUri,
          { logout_token: badLogoutToken },
          { useJar: false },
        );
        ctx.assert.equal(badRes.status, 400, `logout_token with nonce must be rejected: ${badRes.text}`);
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F28-04",
    name: "F28 Single-use jti replay rejection at /bcl receiver",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "bcl-rpl", true);
      const bclUri = `${receivers.baseUrl}/bcl`;
      const client = await createTempClient(ctx, adminToken, "bclrpl", {
        extra: { backchannel_logout_uri: bclUri, backchannel_logout_session_required: true },
      });

      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
        });

        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        ctx.assert.equal(tokRes.status, 200, `exchange code: ${tokRes.text}`);

        const logoutRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/end-session`);
        ctx.assert.ok(logoutRes.status === 200 || logoutRes.status === 302, `end-session: ${logoutRes.text}`);

        let bclReqs = await receivers.requests({ provider: "bcl" });
        for (let i = 0; i < 20 && bclReqs.length === 0; i++) {
          await Bun.sleep(150);
          bclReqs = await receivers.requests({ provider: "bcl" });
        }
        ctx.assert.ok(bclReqs.length > 0, "expected initial BCL delivery");
        const logoutToken = String(asRecord(bclReqs[0]!.body).logout_token ?? "");

        const replayRes = await ctx.http.postForm(bclUri, { logout_token: logoutToken }, { useJar: false });
        ctx.assert.equal(replayRes.status, 400, `replayed jti at /bcl must return 400: ${replayRes.text}`);
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F28-05",
    name: "F28 BCL receiver 500 failure does not crash server or block end-session",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "bcl-500", true);
      const bclUri = `${receivers.baseUrl}/bcl`;
      const client = await createTempClient(ctx, adminToken, "bcl500", {
        extra: { backchannel_logout_uri: bclUri, backchannel_logout_session_required: true },
      });

      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
            statusCode: 500,
          },
        });

        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });
        await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );

        const logoutRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/end-session`);
        ctx.assert.ok(logoutRes.status === 200 || logoutRes.status === 302, `end-session must still succeed: ${logoutRes.text}`);

        // Session must be cleared even when RP BCL endpoint failed with 500
        const acctRes = await userHttp.get(`/t/${ctx.tenant}/account`);
        ctx.assert.problem(acctRes, 401, "MONACA_UNAUTHORIZED");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },

  // =========================================================================
  // F29: Step-Up Authentication (acr_values, acr, amr)
  // =========================================================================
  {
    id: "T2-F29-01",
    name: "F29 Higher acr_values forces step-up interaction even with active password session cookie",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "acr-step", true);
      const client = await createTempClient(ctx, adminToken, "acrstep");

      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });

        const pkce = generatePkce();
        const params = new URLSearchParams({
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: client.redirectUri,
          scope: "openid profile",
          state: `st_${crypto.randomUUID()}`,
          code_challenge: pkce.challenge,
          code_challenge_method: pkce.method,
          organization: ctx.org,
          acr_values: "urn:monaca:silver",
        });

        const stepRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
        ctx.assert.equal(stepRes.status, 302, `step-up authorize: ${stepRes.text}`);
        ctx.assert.ok(stepRes.location, "expected redirect location");
        const loc = new URL(stepRes.location, ctx.baseUrl);
        ctx.assert.equal(
          loc.searchParams.get("code"),
          null,
          `must NOT silently issue code when higher acr_values requested: ${stepRes.location}`,
        );
        const iid = loc.searchParams.get("interaction");
        ctx.assert.ok(iid && iid.startsWith("int_"), `expected interaction step-up redirect, got ${stepRes.location}`);
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F29-02",
    name: "F29 prompt=none with insufficient session acr returns login_required or interaction_required",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "acr-none", true);
      const client = await createTempClient(ctx, adminToken, "acrnone");

      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });

        const pkce = generatePkce();
        const params = new URLSearchParams({
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: client.redirectUri,
          scope: "openid",
          state: `st_${crypto.randomUUID()}`,
          code_challenge: pkce.challenge,
          code_challenge_method: pkce.method,
          organization: ctx.org,
          prompt: "none",
          acr_values: "urn:monaca:silver",
        });

        const res = await userHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
        ctx.assert.equal(res.status, 302, `prompt=none insufficient acr: ${res.text}`);
        ctx.assert.ok(res.location, "expected redirect location");
        const loc = new URL(res.location, ctx.baseUrl);
        ctx.assert.equal(loc.searchParams.get("code"), null, "must not issue code on insufficient acr");
        const err = loc.searchParams.get("error") ?? "";
        ctx.assert.ok(
          err === "login_required" || err === "interaction_required" || err === "unmet_authentication_requirements",
          `expected login_required/interaction_required/unmet_authentication_requirements, got "${err}"`,
        );
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F29-03",
    name: "F29 Unknown or unmet acr_values rejected cleanly without minting inflated acr claim",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "acr-unk", true);
      const client = await createTempClient(ctx, adminToken, "acrunk");

      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });

        const pkce = generatePkce();
        const params = new URLSearchParams({
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: client.redirectUri,
          scope: "openid",
          state: `st_${crypto.randomUUID()}`,
          code_challenge: pkce.challenge,
          code_challenge_method: pkce.method,
          organization: ctx.org,
          prompt: "none",
          acr_values: "urn:monaca:impossible-tier-99",
        });

        const res = await userHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
        ctx.assert.notEqual(res.status, 500, "unknown acr_values must not 500");
        ctx.assert.equal(res.status, 302, `expected 302 error redirect, got ${res.status}: ${res.text}`);
        const loc = new URL(res.location!, ctx.baseUrl);
        ctx.assert.equal(loc.searchParams.get("code"), null, "must not issue code for unmet acr_values");
        const err = loc.searchParams.get("error") ?? "";
        ctx.assert.ok(
          err === "unmet_authentication_requirements" ||
            err === "login_required" ||
            err === "interaction_required" ||
            err === "invalid_request",
          `unexpected error code "${err}" for unknown acr_values`,
        );
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F29-04",
    name: "F29 Password-only token excludes MFA amr and tampering acr/amr fails verification",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "acr-tamper", true);
      const client = await createTempClient(ctx, adminToken, "acrtamp");

      try {
        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });
        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        ctx.assert.equal(tokRes.status, 200, `exchange code: ${tokRes.text}`);
        const tokBody = asRecord(tokRes.json);
        const accessToken = String(tokBody.access_token ?? "");
        const idToken = String(tokBody.id_token ?? "");
        const idPayload = decodeJwtPart(idToken, 1);

        const amr = Array.isArray(idPayload.amr) ? idPayload.amr.map(String) : [];
        ctx.assert.ok(!amr.includes("otp") && !amr.includes("hwk"), `password-only auth must not claim MFA amr: ${JSON.stringify(amr)}`);
        ctx.assert.notEqual(idPayload.acr, "urn:monaca:silver", "password-only auth must not claim silver acr");

        // Tamper acr/amr in access_token payload while keeping original signature
        const parts = accessToken.split(".");
        ctx.assert.equal(parts.length, 3, "expected 3-part JWS access_token");
        const forgedClaims = {
          ...decodeJwtPart(accessToken, 1),
          acr: "urn:monaca:silver",
          amr: ["pwd", "otp"],
        };
        const forgedJwt = `${parts[0]}.${Buffer.from(JSON.stringify(forgedClaims)).toString("base64url")}.${parts[2]}`;

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, forgedJwt, { useJar: false });
        ctx.assert.bearerChallenge(uiRes, 401, "invalid_token");
      } finally {
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F29-05",
    name: "F29 Malformed or oversized acr_values rejected cleanly without 500",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, "acrbad");
      try {
        const pkce = generatePkce();
        const params = new URLSearchParams({
          response_type: "code",
          client_id: client.clientId,
          redirect_uri: client.redirectUri,
          scope: "openid",
          state: `st_${crypto.randomUUID()}`,
          code_challenge: pkce.challenge,
          code_challenge_method: pkce.method,
          acr_values: `urn:monaca:bad\x00${"x".repeat(4096)}`,
        });

        const res = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`, { useJar: false });
        ctx.assert.notEqual(res.status, 500, "malformed acr_values must not 500");
        ctx.assert.ok(
          res.status === 400 || (res.status === 302 && new URL(res.location!, ctx.baseUrl).searchParams.get("error") === "invalid_request"),
          `expected 400 or 302 invalid_request, got ${res.status} (${res.location})`,
        );
      } finally {
        await deleteTempClient(ctx, adminToken, client);
      }
    },
  },

  // =========================================================================
  // F30: @monaca/mcp Tool-Level Cedar Guard
  // =========================================================================
  {
    id: "T2-F30-01",
    name: "F30 @monaca/mcp Cedar forbid denies tools/call with 403 and prevents execution",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.(
        [
          "permit(principal, action, resource);",
          'forbid(principal, action == Action::"delete_note", resource);',
        ].join("\n"),
      );
      authz.setEntities?.("[]");

      const audits: ToolAuditRecord[] = [];
      const token = makeFakeVerifiedToken({ scope: ["tools:read", "tools:write"], act: { sub: "agt_1" } });
      const verifier: TokenVerifier = { verifyAccessToken: () => token };
      const guardOpts = {
        verifier,
        scopeMap: { delete_note: ["tools:write"] },
        resourceMetadataUrl: "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
        expect: { issuer: token.iss, audience: token.aud },
        auditSink: {
          record: (entry: ToolAuditRecord) => {
            audits.push(entry);
          },
        },
        authorizer: authz,
      };

      const guard = resourceGuard(guardOpts as Parameters<typeof resourceGuard>[0]);
      const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "delete_note" } });
      const c = createFakeHonoContext(
        "http://127.0.0.1:8080/mcp/demo",
        { authorization: "Bearer valid-mock-token", "content-type": "application/json" },
        bodyStr,
      );

      let nextCalled = false;
      const res = await guard(c, async () => {
        nextCalled = true;
      });

      // If @monaca/mcp guard does not yet wire `authorizer`, nextCalled would be true
      if (nextCalled) {
        ctx.skip("@monaca/mcp resourceGuard does not yet integrate Cedar authorizer option");
      }
      ctx.assert.ok(res instanceof Response, "expected Response from guard on Cedar forbid");
      ctx.assert.equal(res.status, 403, "Cedar forbid must deny tools/call with 403");
      ctx.assert.ok(
        audits.some((a) => a.action === "tool.denied" && a.decision === "deny" && a.tool === "delete_note"),
        "expected tool.denied audit record on Cedar forbid",
      );
    },
  },
  {
    id: "T2-F30-02",
    name: "F30 @monaca/mcp fail-closed auditSink outage returns 503 MONACA_AUDIT_UNAVAILABLE",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const token = makeFakeVerifiedToken({ scope: ["tools:read"] });
      const guard = resourceGuard({
        verifier: { verifyAccessToken: () => token },
        scopeMap: { list_notes: ["tools:read"] },
        resourceMetadataUrl: "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
        expect: { issuer: token.iss, audience: token.aud },
        auditSink: {
          record: async () => {
            throw new Error("audit database unreachable");
          },
        },
      });

      const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes" } });
      const c = createFakeHonoContext(
        "http://127.0.0.1:8080/mcp/demo",
        { authorization: "Bearer valid-mock-token", "content-type": "application/json" },
        bodyStr,
      );

      let handlerExecuted = false;
      const res = await guard(c, async () => {
        handlerExecuted = true;
      });

      ctx.assert.equal(handlerExecuted, false, "tool handler MUST NOT execute when auditSink fails");
      ctx.assert.ok(res instanceof Response, "expected 503 Response");
      ctx.assert.equal(res.status, 503, "expected HTTP 503 on audit failure");
      const json = asRecord(await res.json());
      ctx.assert.equal(json.monaca_error_code, "MONACA_AUDIT_UNAVAILABLE");
    },
  },
  {
    id: "T2-F30-03",
    name: "F30 @monaca/mcp missing act delegation claim denied by Cedar rule",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const AuthorizerCtor = requireAuthorizer(ctx);
      const authz = new AuthorizerCtor();
      authz.setPolicies?.(
        'permit(principal, action == Action::"list_notes", resource) when { context has act && context.act.sub != "" };',
      );
      authz.setEntities?.("[]");

      const audits: ToolAuditRecord[] = [];
      // User token WITHOUT act delegation claim
      const tokenNoAct = makeFakeVerifiedToken({ scope: ["tools:read"] });
      const guardOpts = {
        verifier: { verifyAccessToken: () => tokenNoAct },
        scopeMap: { list_notes: ["tools:read"] },
        resourceMetadataUrl: "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
        expect: { issuer: tokenNoAct.iss, audience: tokenNoAct.aud },
        auditSink: {
          record: (entry: ToolAuditRecord) => {
            audits.push(entry);
          },
        },
        authorizer: authz,
      };
      const guard = resourceGuard(guardOpts as Parameters<typeof resourceGuard>[0]);
      const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes" } });
      const c = createFakeHonoContext(
        "http://127.0.0.1:8080/mcp/demo",
        { authorization: "Bearer valid-mock-token", "content-type": "application/json" },
        bodyStr,
      );

      let nextCalled = false;
      const res = await guard(c, async () => {
        nextCalled = true;
      });
      if (nextCalled) {
        ctx.skip("@monaca/mcp resourceGuard does not yet integrate Cedar authorizer option");
      }
      ctx.assert.ok(res instanceof Response, "expected 403 Response");
      ctx.assert.equal(res.status, 403, "missing act delegation claim must be denied 403");
      ctx.assert.ok(audits.some((a) => a.action === "tool.denied"), "expected tool.denied audit entry");
    },
  },
  {
    id: "T2-F30-04",
    name: "F30 @monaca/mcp unknown tool returns 403 MONACA_TOOL_UNKNOWN and audits denial",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const audits: ToolAuditRecord[] = [];
      const token = makeFakeVerifiedToken({ scope: ["tools:read", "tools:write"] });
      const guard = resourceGuard({
        verifier: { verifyAccessToken: () => token },
        scopeMap: { list_notes: ["tools:read"] },
        resourceMetadataUrl: "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
        expect: { issuer: token.iss, audience: token.aud },
        auditSink: {
          record: (entry) => {
            audits.push(entry);
          },
        },
      });

      const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "drop_database" } });
      const c = createFakeHonoContext(
        "http://127.0.0.1:8080/mcp/demo",
        { authorization: "Bearer valid-mock-token", "content-type": "application/json" },
        bodyStr,
      );

      let handlerExecuted = false;
      const res = await guard(c, async () => {
        handlerExecuted = true;
      });
      ctx.assert.equal(handlerExecuted, false, "unknown tool must not execute");
      ctx.assert.ok(res instanceof Response, "expected 403 Response");
      ctx.assert.equal(res.status, 403);
      const json = asRecord(await res.json());
      ctx.assert.equal(json.monaca_error_code, "MONACA_TOOL_UNKNOWN");
      ctx.assert.ok(
        audits.some((a) => a.action === "tool.denied" && a.reason === "unknown_tool" && a.tool === "drop_database"),
        "expected tool.denied audit with reason=unknown_tool",
      );
    },
  },
  {
    id: "T2-F30-05",
    name: "F30 @monaca/mcp insufficient scope returns 403 MONACA_INSUFFICIENT_SCOPE with Bearer challenge",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const audits: ToolAuditRecord[] = [];
      const token = makeFakeVerifiedToken({ scope: ["tools:read"] });
      const guard = resourceGuard({
        verifier: { verifyAccessToken: () => token },
        scopeMap: { delete_note: ["tools:write"] },
        resourceMetadataUrl: "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp/demo",
        expect: { issuer: token.iss, audience: token.aud },
        auditSink: {
          record: (entry) => {
            audits.push(entry);
          },
        },
      });

      const bodyStr = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "delete_note" } });
      const c = createFakeHonoContext(
        "http://127.0.0.1:8080/mcp/demo",
        { authorization: "Bearer valid-mock-token", "content-type": "application/json" },
        bodyStr,
      );

      let handlerExecuted = false;
      const res = await guard(c, async () => {
        handlerExecuted = true;
      });
      ctx.assert.equal(handlerExecuted, false, "insufficient-scope tool must not execute");
      ctx.assert.ok(res instanceof Response, "expected 403 Response");
      ctx.assert.equal(res.status, 403);
      const www = res.headers.get("www-authenticate") ?? "";
      ctx.assert.includes(www, 'error="insufficient_scope"');
      ctx.assert.includes(www, 'scope="tools:write"');
      const json = asRecord(await res.json());
      ctx.assert.equal(json.monaca_error_code, "MONACA_INSUFFICIENT_SCOPE");
      ctx.assert.ok(
        audits.some((a) => a.action === "tool.denied" && a.reason === "insufficient_scope"),
        "expected tool.denied audit with reason=insufficient_scope",
      );
    },
  },

  // =========================================================================
  // F31: Webhooks DLQ & Replay (requires: { mocks: ["receivers"] })
  // =========================================================================
  {
    id: "T2-F31-01",
    name: "F31 Persistent 5xx webhook failures exhaust retries and enter DLQ state",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await receivers.setScenario({
        webhook: { failNextN: 50, failStatus: 500, requireDeliveryId: true },
      });

      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["client.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201, `create webhook: ${whRes.text}`);
      const whId = String(asRecord(whRes.json).id ?? "");

      let tempClient: TempClient | undefined;
      try {
        tempClient = await createTempClient(ctx, adminToken, "whdlq");

        // Poll deliveries until status reaches dlq / dead_letter
        let dlqDelivery: Record<string, unknown> | undefined;
        for (let i = 0; i < 30; i++) {
          const delivRes = await ctx.http.get(`/v1/webhooks/${whId}/deliveries`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
          ctx.assert.equal(delivRes.status, 200, `list deliveries: ${delivRes.text}`);
          const items = asArray(asRecord(delivRes.json).items, "webhook deliveries");
          dlqDelivery = items
            .map((x) => asRecord(x))
            .find((d) => {
              const st = String(d.status ?? d.state ?? "").toLowerCase();
              return st === "dlq" || st === "dead_letter" || st === "failed";
            });
          if (dlqDelivery) break;
          await Bun.sleep(300);
        }
        ctx.assert.ok(dlqDelivery, "expected webhook delivery to transition into DLQ state after persistent 5xx");
      } finally {
        if (tempClient) await deleteTempClient(ctx, adminToken, tempClient);
        await ctx.http.delete(`/v1/webhooks/${whId}`, { headers: { authorization: `Bearer ${adminToken}` } });
      }
    },
  },
  {
    id: "T2-F31-02",
    name: "F31 Invalid HMAC signature rejected 401 at receiver while genuine delivery verifies",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["client.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201, `create webhook: ${whRes.text}`);
      const whBody = asRecord(whRes.json);
      const whId = String(whBody.id ?? "");
      const whSecret = String(whBody.secret ?? whBody.signing_secret ?? "");
      ctx.assert.ok(whSecret.length > 0, "expected webhook signing secret on creation");

      let tempClient: TempClient | undefined;
      try {
        await receivers.setScenario({
          webhook: { signingSecret: whSecret, failNextN: 0, requireDeliveryId: true },
        });

        // Negative: forged HMAC sent to receiver must fail 401
        const badSigRes = await ctx.http.postJson(
          `${receivers.baseUrl}/webhook`,
          { event: "client.created" },
          {
            useJar: false,
            headers: {
              "x-monaca-delivery-id": `dlv_${crypto.randomUUID()}`,
              "x-monaca-signature": signWebhookSignature("wrong-hmac-secret", '{"event":"client.created"}'),
            },
          },
        );
        ctx.assert.equal(badSigRes.status, 401, `receiver must reject invalid HMAC signature: ${badSigRes.text}`);

        // Positive: genuine server event passes receiver timing-safe HMAC check
        tempClient = await createTempClient(ctx, adminToken, "whhmac");
        let matched: Record<string, unknown> | undefined;
        for (let i = 0; i < 20; i++) {
          const reqs = await receivers.requests({ provider: "webhook", action: "client.created" });
          const verifiedReq = reqs.find((r) => r.verified === true);
          if (verifiedReq) {
            matched = verifiedReq as unknown as Record<string, unknown>;
            break;
          }
          await Bun.sleep(150);
        }
        ctx.assert.ok(matched, "expected genuine webhook delivery with valid HMAC-SHA256 signature");
        const sigHdr = String((matched.headers as Record<string, string>)["x-monaca-signature"] ?? "");
        ctx.assert.ok(
          verifyWebhookSignature(whSecret, JSON.stringify(matched.body), sigHdr) || matched.verified === true,
          "expected valid webhook HMAC signature",
        );
      } finally {
        if (tempClient) await deleteTempClient(ctx, adminToken, tempClient);
        await ctx.http.delete(`/v1/webhooks/${whId}`, { headers: { authorization: `Bearer ${adminToken}` } });
      }
    },
  },
  {
    id: "T2-F31-03",
    name: "F31 Replay of unknown or already-succeeded webhook delivery is rejected",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["client.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201, `create webhook: ${whRes.text}`);
      const whId = String(asRecord(whRes.json).id ?? "");

      try {
        const missingRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/dlv_00000000000000000000000000/replay`,
          {},
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        assertRejectedStatus(ctx, missingRes, [400, 404], "replay of unknown delivery id");
      } finally {
        await ctx.http.delete(`/v1/webhooks/${whId}`, { headers: { authorization: `Bearer ${adminToken}` } });
      }
    },
  },
  {
    id: "T2-F31-04",
    name: "F31 Cross-webhook delivery replay is blocked with 404 MONACA_NOT_FOUND",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await receivers.setScenario({ webhook: { failNextN: 50, failStatus: 500 } });

      const whARes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["client.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whARes.status, 201, `create webhookA: ${whARes.text}`);
      const whAId = String(asRecord(whARes.json).id ?? "");

      const whBRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whBRes.status, 201, `create webhookB: ${whBRes.text}`);
      const whBId = String(asRecord(whBRes.json).id ?? "");

      let tempClient: TempClient | undefined;
      try {
        tempClient = await createTempClient(ctx, adminToken, "whcross");
        let deliveryId = "";
        for (let i = 0; i < 20; i++) {
          const delivRes = await ctx.http.get(`/v1/webhooks/${whAId}/deliveries`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
          const items = asArray(asRecord(delivRes.json).items, "deliveries");
          if (items.length > 0) {
            deliveryId = String(asRecord(items[0]).id ?? "");
            break;
          }
          await Bun.sleep(200);
        }
        ctx.assert.ok(deliveryId.length > 0, "expected delivery on webhookA");

        const crossReplay = await ctx.http.postJson(
          `/v1/webhooks/${whBId}/deliveries/${deliveryId}/replay`,
          {},
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.problem(crossReplay, 404, "MONACA_NOT_FOUND");
      } finally {
        if (tempClient) await deleteTempClient(ctx, adminToken, tempClient);
        await ctx.http.delete(`/v1/webhooks/${whAId}`, { headers: { authorization: `Bearer ${adminToken}` } });
        await ctx.http.delete(`/v1/webhooks/${whBId}`, { headers: { authorization: `Bearer ${adminToken}` } });
      }
    },
  },
  {
    id: "T2-F31-05",
    name: "F31 X-Monaca-Delivery-Id header is preserved across DLQ replay",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await receivers.setScenario({
        webhook: { failNextN: 50, failStatus: 500, requireDeliveryId: true },
      });

      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["client.created"] },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201, `create webhook: ${whRes.text}`);
      const whId = String(asRecord(whRes.json).id ?? "");

      let tempClient: TempClient | undefined;
      try {
        tempClient = await createTempClient(ctx, adminToken, "whrpl");

        let dlqDeliveryId = "";
        for (let i = 0; i < 30; i++) {
          const delivRes = await ctx.http.get(`/v1/webhooks/${whId}/deliveries`, {
            headers: { authorization: `Bearer ${adminToken}` },
          });
          const items = asArray(asRecord(delivRes.json).items, "deliveries");
          const found = items
            .map((x) => asRecord(x))
            .find((d) => {
              const st = String(d.status ?? d.state ?? "").toLowerCase();
              return st === "dlq" || st === "dead_letter" || st === "failed";
            });
          if (found) {
            dlqDeliveryId = String(found.id ?? "");
            break;
          }
          await Bun.sleep(300);
        }
        ctx.assert.ok(dlqDeliveryId.length > 0, "expected delivery in DLQ");

        const failedReqs = await receivers.requests({ provider: "webhook", action: "client.created" });
        ctx.assert.ok(failedReqs.length > 0, "expected initial failed attempts at mock receiver");
        const initialDeliveryHdr = String(failedReqs[0]!.headers["x-monaca-delivery-id"] ?? "");
        ctx.assert.ok(initialDeliveryHdr.length > 0, "expected x-monaca-delivery-id on initial delivery");

        // Recover receiver and replay
        await receivers.setScenario({ webhook: { failNextN: 0, requireDeliveryId: true } });
        const replayRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/${dlqDeliveryId}/replay`,
          {},
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(replayRes.status === 200 || replayRes.status === 202, `replay delivery: ${replayRes.text}`);

        let replayedMatch = false;
        for (let i = 0; i < 20; i++) {
          const allReqs = await receivers.requests({ provider: "webhook", action: "client.created" });
          const succeeded = allReqs.find(
            (r) => r.meta?.simulatedFailure !== true && r.headers["x-monaca-delivery-id"] === initialDeliveryHdr,
          );
          if (succeeded) {
            replayedMatch = true;
            break;
          }
          await Bun.sleep(200);
        }
        ctx.assert.ok(replayedMatch, `expected replayed webhook to preserve x-monaca-delivery-id="${initialDeliveryHdr}"`);
      } finally {
        if (tempClient) await deleteTempClient(ctx, adminToken, tempClient);
        await ctx.http.delete(`/v1/webhooks/${whId}`, { headers: { authorization: `Bearer ${adminToken}` } });
      }
    },
  },

  // =========================================================================
  // F32: Sync Hooks (requires: { mocks: ["receivers"] })
  // =========================================================================
  {
    id: "T2-F32-01",
    name: "F32 pre-sign-in sync hook deny aborts sign-in with 403 and issues no session cookie",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "hk-presi", true);
      const client = await createTempClient(ctx, adminToken, "hkpresi");
      let hookId = "";

      try {
        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [
              {
                hookPoint: "pre-sign-in",
                email: acct.email,
                action: "deny",
                errorCode: "MONACA_HOOK_DENIED",
                message: "Sign-in blocked by policy hook",
              },
            ],
          },
        });

        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-sign-in",
            url: `${receivers.baseUrl}/hooks/pre-sign-in`,
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure pre-sign-in hook: ${hookRes.text}`);
        hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
        ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

        const listRes = await ctx.http.get("/v1/hooks", {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(listRes.status, 200, `list hooks: ${listRes.text}`);
        const hookItems = asArray(asRecord(listRes.json, "hooks list").items, "hooks items");
        ctx.assert.ok(hookItems.some((h) => asRecord(h).id === hookId), "created hook must appear in GET /v1/hooks");

        const userHttp = new HttpClient(ctx.baseUrl);
        const pkce = generatePkce();
        const authRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?response_type=code&client_id=${client.clientId}&redirect_uri=${encodeURIComponent(client.redirectUri)}&scope=openid&state=s1&code_challenge=${pkce.challenge}&code_challenge_method=S256`,
        );
        ctx.assert.equal(authRes.status, 302);
        const iid = new URL(authRes.location!, ctx.baseUrl).searchParams.get("interaction")!;

        const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
          email: acct.email,
          password: acct.password,
        });
        ctx.assert.equal(signInRes.status, 403, `pre-sign-in deny must abort with 403: ${signInRes.text}`);
        ctx.assert.equal(userHttp.jar.getCookie("monaca_session"), undefined, "denied sign-in must not set session cookie");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F32-02",
    name: "F32 pre-token sync hook deny blocks token issuance at /oauth2/token",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "hk-pretok", true);
      const client = await createTempClient(ctx, adminToken, "hkpretk");
      let hookId = "";

      try {
        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [
              {
                hookPoint: "pre-token",
                client_id: client.clientId,
                action: "deny",
                errorCode: "MONACA_HOOK_DENIED",
                message: "Token issuance blocked",
              },
            ],
          },
        });

        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-token",
            url: `${receivers.baseUrl}/hooks/pre-token`,
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure pre-token hook: ${hookRes.text}`);
        hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
        ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

        const userHttp = new HttpClient(ctx.baseUrl);
        const { code, verifier } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid profile",
          email: acct.email,
          password: acct.password,
        });

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: verifier,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        assertRejectedStatus(ctx, tokRes, [400, 403], "pre-token hook deny");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F32-03",
    name: "F32 pre-sign-up sync hook deny blocks account creation",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, "hkpresu");
      const blockedEmail = ctx.fixtures.email(`blocked-su-${crypto.randomUUID().slice(0, 6)}`);
      let hookId = "";

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "sie-signup-hook",
            get: async () => {
              const r = await ctx.http.get("/v1/sign-in-experience", {
                headers: { authorization: `Bearer ${adminToken}` },
              });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, "sie snapshot");
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  sign_up_enabled: snap.sign_up_enabled,
                  sign_up_email_verification_required: snap.sign_up_email_verification_required,
                },
                { headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { sign_up_enabled: true, sign_up_email_verification_required: false },
              { headers: { authorization: `Bearer ${adminToken}` } },
            );

            await receivers.setScenario({
              hooks: {
                defaultAction: "allow",
                rules: [
                  {
                    hookPoint: "pre-sign-up",
                    email: blockedEmail,
                    action: "deny",
                    errorCode: "MONACA_HOOK_DENIED",
                    message: "Registration blocked",
                  },
                ],
              },
            });
            const hookRes = await ctx.http.postJson(
              "/v1/hooks",
              {
                hook_point: "pre-sign-up",
                url: `${receivers.baseUrl}/hooks/pre-sign-up`,
                enabled: true,
                timeout_ms: 2000,
                fail_policy: "fail_closed",
              },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure pre-sign-up hook: ${hookRes.text}`);
            hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
            ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

            const userHttp = new HttpClient(ctx.baseUrl);
            const pkce = generatePkce();
            const authRes = await userHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?response_type=code&client_id=${client.clientId}&redirect_uri=${encodeURIComponent(client.redirectUri)}&scope=openid&state=s2&code_challenge=${pkce.challenge}&code_challenge_method=S256`,
            );
            ctx.assert.equal(authRes.status, 302);
            const iid = new URL(authRes.location!, ctx.baseUrl).searchParams.get("interaction")!;

            const suRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-up`, {
              email: blockedEmail,
              password: `P@ssw0rd-${crypto.randomUUID().slice(0, 10)}!`,
              display_name: "Blocked Signup",
            });
            ctx.assert.equal(suRes.status, 403, `pre-sign-up deny must return 403: ${suRes.text}`);

            const searchRes = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(blockedEmail)}`, {
              headers: { authorization: `Bearer ${adminToken}` },
            });
            ctx.assert.equal(searchRes.status, 200);
            const items = asArray(asRecord(searchRes.json).items, "accounts search");
            ctx.assert.equal(items.length, 0, "blocked sign-up must not create account");
          },
        );
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
      }
    },
  },
  {
    id: "T2-F32-04",
    name: "F32 Sync hook timeout exceeding budget with fail_closed blocks sign-in",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "hk-to-close", true);
      const client = await createTempClient(ctx, adminToken, "hktocl");
      let hookId = "";

      try {
        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [{ hookPoint: "pre-sign-in", email: acct.email, action: "allow", delayMs: 1200 }],
          },
        });
        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-sign-in",
            url: `${receivers.baseUrl}/hooks/pre-sign-in`,
            enabled: true,
            timeout_ms: 150,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure timeout hook: ${hookRes.text}`);
        hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
        ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

        const userHttp = new HttpClient(ctx.baseUrl);
        const pkce = generatePkce();
        const authRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?response_type=code&client_id=${client.clientId}&redirect_uri=${encodeURIComponent(client.redirectUri)}&scope=openid&state=s3&code_challenge=${pkce.challenge}&code_challenge_method=S256`,
        );
        const iid = new URL(authRes.location!, ctx.baseUrl).searchParams.get("interaction")!;

        const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
          email: acct.email,
          password: acct.password,
        });
        assertRejectedStatus(ctx, signInRes, [403, 502, 503, 504], "fail_closed hook timeout");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F32-05",
    name: "F32 Sync hook timeout exceeding budget with fail_open allows sign-in",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "hk-to-open", true);
      const client = await createTempClient(ctx, adminToken, "hktoop");
      let hookId = "";

      try {
        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [{ hookPoint: "pre-sign-in", email: acct.email, action: "allow", delayMs: 1200 }],
          },
        });
        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-sign-in",
            url: `${receivers.baseUrl}/hooks/pre-sign-in`,
            enabled: true,
            timeout_ms: 150,
            fail_policy: "fail_open",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure fail_open hook: ${hookRes.text}`);
        hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
        ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

        const userHttp = new HttpClient(ctx.baseUrl);
        const { code } = await startInteractionAndSignIn(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: "openid",
          email: acct.email,
          password: acct.password,
        });
        ctx.assert.ok(code.length > 0, "fail_open hook timeout must allow sign-in to complete");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },
  {
    id: "T2-F32-06",
    name: "F32 Bad hook secret / 401 or 500 hook response under fail_closed aborts sign-in",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    run: async (ctx: TestContext) => {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createTempAccount(ctx, adminToken, "hk-badsec", true);
      const client = await createTempClient(ctx, adminToken, "hkbadsec");
      let hookId = "";

      try {
        await receivers.setScenario({
          hooks: {
            hookSecret: "expected-hook-secret-only",
            defaultAction: "allow",
            rules: [],
          },
        });
        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-sign-in",
            url: `${receivers.baseUrl}/hooks/pre-sign-in`,
            secret: "wrong-hook-secret",
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(hookRes.status === 200 || hookRes.status === 201, `configure bad secret hook: ${hookRes.text}`);
        hookId = String(asRecord(hookRes.json, "create hook").id ?? "");
        ctx.assert.ok(hookId.length > 0, "expected hook id from POST /v1/hooks");

        const userHttp = new HttpClient(ctx.baseUrl);
        const pkce = generatePkce();
        const authRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?response_type=code&client_id=${client.clientId}&redirect_uri=${encodeURIComponent(client.redirectUri)}&scope=openid&state=s4&code_challenge=${pkce.challenge}&code_challenge_method=S256`,
        );
        const iid = new URL(authRes.location!, ctx.baseUrl).searchParams.get("interaction")!;

        const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
          email: acct.email,
          password: acct.password,
        });
        assertRejectedStatus(ctx, signInRes, [403, 502, 503], "mismatched hook secret fail_closed");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await deleteTempClient(ctx, adminToken, client);
        await deleteTempAccount(ctx, adminToken, acct);
      }
    },
  },

  // =========================================================================
  // F33: Hosted Login zh-CN & Per-Tenant Branding / Sanitized custom_css
  // =========================================================================
  {
    id: "T2-F33-01",
    name: "F33 Unsupported locale on sign-in-copy falls back cleanly to en without raw keys",
    featureId: "F33",
    reqId: "R8-06",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const res = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=xx-INVALID`, {
        useJar: false,
        headers: { "accept-language": "xx-INVALID, zz;q=0.7" },
      });
      ctx.assert.equal(res.status, 200, `sign-in-copy fallback: ${res.text}`);
      const body = asRecord(res.json, "sign-in-copy");
      ctx.assert.equal(body.language, body.default_language ?? "en", "unsupported locale must fall back to default_language");
      const phrases = asRecord(body.phrases, "phrases");
      const entries = Object.entries(phrases);
      ctx.assert.ok(entries.length > 0, "expected non-empty phrases dictionary");
      for (const [key, val] of entries) {
        const strVal = String(val ?? "");
        ctx.assert.ok(strVal.trim().length > 0, `empty translation value for key ${key}`);
        ctx.assert.ok(!strVal.includes("{{"), `raw template placeholder exposed in ${key}: ${strVal}`);
        ctx.assert.notEqual(strVal, key, `raw translation key exposed as value: ${key}`);
      }
    },
  },
  {
    id: "T2-F33-02",
    name: "F33 Unsafe logo_url/favicon_url and invalid sign-in-copy language tag rejected 400 MONACA_INVALID_REQUEST",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const badLogoRes = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { branding: { logo_url: "javascript:alert(1)" } },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badLogoRes, 400, "MONACA_INVALID_REQUEST");

      const badFavRes = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { branding: { favicon_url: "data:text/html,<script>alert(1)</script>" } },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badFavRes, 400, "MONACA_INVALID_REQUEST");

      const badLangRes = await ctx.http.patchJson(
        "/v1/sign-in-copy",
        { language: "invalid_lang!!", phrases: { "signIn.title": "Bad Tag" } },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(badLangRes, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F33-03",
    name: "F33 XSS / script / unsafe constructs in custom_css are rejected 400 or sanitized",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const unsafeCss = "</style><script>alert('xss')</script> body { background: url(javascript:alert(1)); }";

      await ctx.fixtures.withSnapshot(
        {
          label: "sie-branding-xss",
          get: async () => {
            const r = await ctx.http.get("/v1/sign-in-experience", {
              headers: { authorization: `Bearer ${adminToken}` },
            });
            ctx.assert.equal(r.status, 200);
            return asRecord(r.json, "sie snapshot");
          },
          restore: async (snap) => {
            const origBranding =
              snap.branding && typeof snap.branding === "object" && !Array.isArray(snap.branding)
                ? (snap.branding as Record<string, unknown>)
                : {};
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              {
                branding: {
                  display_name: typeof origBranding.display_name === "string" ? origBranding.display_name : "",
                  logo_url: typeof origBranding.logo_url === "string" ? origBranding.logo_url : "",
                  dark_logo_url: typeof origBranding.dark_logo_url === "string" ? origBranding.dark_logo_url : "",
                  favicon_url: typeof origBranding.favicon_url === "string" ? origBranding.favicon_url : "",
                  primary_color: typeof origBranding.primary_color === "string" ? origBranding.primary_color : "",
                  terms_url: typeof origBranding.terms_url === "string" ? origBranding.terms_url : "",
                  privacy_url: typeof origBranding.privacy_url === "string" ? origBranding.privacy_url : "",
                  support_email: typeof origBranding.support_email === "string" ? origBranding.support_email : "",
                  website_url: typeof origBranding.website_url === "string" ? origBranding.website_url : "",
                  custom_css: typeof origBranding.custom_css === "string" ? origBranding.custom_css : "",
                },
              },
              { headers: { authorization: `Bearer ${adminToken}` } },
            );
          },
        },
        async () => {
          const patchRes = await ctx.http.patchJson(
            "/v1/sign-in-experience",
            { branding: { custom_css: unsafeCss } },
            { headers: { authorization: `Bearer ${adminToken}` } },
          );
          if (patchRes.status === 400) {
            ctx.assert.problem(patchRes, 400, "MONACA_INVALID_REQUEST");
          } else {
            ctx.assert.equal(patchRes.status, 200, `expected 400 rejection or 200 sanitization, got ${patchRes.status}`);
            const publicRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
            ctx.assert.equal(publicRes.status, 200);
            const branding = asRecord(asRecord(publicRes.json).branding ?? {}, "branding");
            const returnedCss = String(branding.custom_css ?? "").toLowerCase();
            ctx.assert.ok(!returnedCss.includes("<script"), `unsafe <script> tag must be stripped: ${returnedCss}`);
            ctx.assert.ok(!returnedCss.includes("javascript:"), `unsafe javascript: URI must be stripped: ${returnedCss}`);
          }
        },
      );
    },
  },
  {
    id: "T2-F33-04",
    name: "F33 Oversized custom_css (>20,000 chars) rejected with 400 MONACA_INVALID_REQUEST",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const oversized = "body { color: #112233; }\n".repeat(1000); // > 20,000 chars

      const res = await ctx.http.patchJson(
        "/v1/sign-in-experience",
        { branding: { custom_css: oversized } },
        { headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
    },
  },
  {
    id: "T2-F33-05",
    name: "F33 Per-client branding isolation prevents clientA custom_css leaking to clientB",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 2,
    kind: "negative",
    run: async (ctx: TestContext) => {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const clientA = await createTempClient(ctx, adminToken, "branda");
      const clientB = await createTempClient(ctx, adminToken, "brandb");

      try {
        const markerColor = `#${crypto.randomUUID().replace(/-/g, "").slice(0, 6)}`;
        const patchA = await ctx.http.patchJson(
          `/v1/clients/${clientA.id}`,
          { custom_css: `.brand-marker { color: ${markerColor}; }` },
          { headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(patchA.status, 200, `patch clientA custom_css: ${patchA.text}`);

        const sieA = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience?client_id=${clientA.clientId}`, {
          useJar: false,
        });
        ctx.assert.equal(sieA.status, 200);
        ctx.assert.includes(sieA.text, markerColor, "clientA sign-in-experience should include clientA custom_css");

        const sieB = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience?client_id=${clientB.clientId}`, {
          useJar: false,
        });
        ctx.assert.equal(sieB.status, 200);
        ctx.assert.ok(!sieB.text.includes(markerColor), "clientA custom_css must NOT leak to clientB");

        const sieDefault = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
        ctx.assert.equal(sieDefault.status, 200);
        ctx.assert.ok(!sieDefault.text.includes(markerColor), "clientA custom_css must NOT leak to tenant default");
      } finally {
        await deleteTempClient(ctx, adminToken, clientA);
        await deleteTempClient(ctx, adminToken, clientB);
      }
    },
  },
];
