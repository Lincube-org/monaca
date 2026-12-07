import { SignJWT } from "jose";
import type { ResourceGuardOptions, ToolAuditRecord, VerifiedToken as McpVerifiedToken } from "@monaca/mcp";
import { probeServerCapabilities, type CoreAuthorizerLike } from "../../lib/capabilities.ts";
import {
  base64UrlDecode,
  generateEs256KeyPair,
  generatePkce,
  signClientAssertion,
  totpCode,
  type Es256KeyMaterial,
} from "../../lib/crypto.ts";
import type { HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

// ---------------------------------------------------------------------------
// Local Helpers (strict TS6, per-test cleanup, dynamic per-test clients)
// ---------------------------------------------------------------------------

function asRecord(value: unknown, ctx: TestContext, label = "JSON object"): Record<string, unknown> {
  ctx.assert.ok(value !== null && typeof value === "object" && !Array.isArray(value), `${label} must be an object`);
  return value as Record<string, unknown>;
}

function asArray(value: unknown, ctx: TestContext, label = "JSON array"): unknown[] {
  ctx.assert.ok(Array.isArray(value), `${label} must be an array`);
  return value;
}

function decodeJwtParts(token: string, ctx: TestContext): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const parts = token.split(".");
  ctx.assert.equal(parts.length, 3, "JWT must have 3 segments");
  const hdrRaw = parts[0];
  const payRaw = parts[1];
  ctx.assert.ok(hdrRaw && payRaw, "JWT header and payload must be non-empty");
  const header = JSON.parse(base64UrlDecode(hdrRaw).toString("utf8")) as unknown;
  const payload = JSON.parse(base64UrlDecode(payRaw).toString("utf8")) as unknown;
  return {
    header: asRecord(header, ctx, "JWT header"),
    payload: asRecord(payload, ctx, "JWT payload"),
  };
}

function isCedarAllowed(result: boolean | Record<string, unknown> | undefined): boolean {
  if (typeof result === "boolean") return result;
  if (result && typeof result === "object") {
    if (result.allowed === true) return true;
    const dec = result.decision;
    if (typeof dec === "string" && dec.toLowerCase() === "allow") return true;
  }
  return false;
}

function requireAuthorizer(ctx: TestContext): CoreAuthorizerLike {
  if (!ctx.capabilities.core.hasAuthorizer || !ctx.capabilities.core.Authorizer) {
    ctx.skip("Cedar Authorizer is not available in @monaca/core");
  }
  const auth = new ctx.capabilities.core.Authorizer();
  ctx.assert.ok(typeof auth.setPolicies === "function", "Authorizer.setPolicies must be a function");
  ctx.assert.ok(typeof auth.setEntities === "function", "Authorizer.setEntities must be a function");
  ctx.assert.ok(typeof auth.isAuthorized === "function", "Authorizer.isAuthorized must be a function");
  return auth;
}

async function createAccount(
  ctx: TestContext,
  adminToken: string,
  label: string,
  password = `P@ss-${crypto.randomUUID()}`,
): Promise<{ id: string; email: string; password: string; remove: () => Promise<void> }> {
  const email = ctx.fixtures.email(label);
  const res = await ctx.http.postJson(
    "/v1/accounts",
    { email, display_name: `Suite ${label}`, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `createAccount(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createAccount body");
  const id = body.id;
  ctx.assert.ok(typeof id === "string" && id.startsWith("acc_"), "account id must start with acc_");
  // Admission is explicit: the tenant refuses a sign-in into an org the account does not belong to,
  // so a fixture that creates an account and then signs it into `ctx.org` has to admit it first.
  const memRes = await ctx.http.postJson(
    `/v1/orgs/${ctx.org}/members`,
    { account_id: id, role: "member" },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.ok(
    memRes.status === 201 || memRes.status === 204,
    `createAccount(${label}) add-to-org status: ${memRes.text}`,
  );
  return {
    id,
    email,
    password,
    remove: async () => {
      await ctx.http.delete(`/v1/accounts/${id}?confirm=${encodeURIComponent(email)}`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
    },
  };
}

async function createOrg(
  ctx: TestContext,
  adminToken: string,
  label: string,
): Promise<{ id: string; slug: string; archive: () => Promise<void> }> {
  const slug = ctx.fixtures.prefix(label).slice(0, 30);
  const res = await ctx.http.postJson(
    "/v1/orgs",
    { slug },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `createOrg(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createOrg body");
  const id = body.id;
  ctx.assert.ok(typeof id === "string" && id.startsWith("org_"), "org id must start with org_");
  return {
    id,
    slug,
    archive: async () => {
      await ctx.http.patchJson(
        `/v1/orgs/${id}`,
        { state: "archived" },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
    },
  };
}

async function addOrgMember(
  ctx: TestContext,
  adminToken: string,
  org: string,
  accountId: string,
  role: "owner" | "admin" | "member" = "member",
): Promise<void> {
  const res = await ctx.http.postJson(
    `/v1/orgs/${org}/members`,
    { account_id: accountId, role },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `addOrgMember status: ${res.text}`);
}

let clientIdSeq = 0;

function makeClientId(ctx: TestContext, label: string): string {
  const raw = ctx.fixtures
    .prefix(label)
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  if (raw.length >= 2 && raw.length <= 32) {
    return raw;
  }
  clientIdSeq += 1;
  const hash = new Bun.CryptoHasher("sha256")
    .update(`${raw}:${clientIdSeq}`)
    .digest("hex")
    .slice(0, 6);
  const prefixPart = raw.slice(0, 32 - 1 - hash.length).replace(/-+$/g, "");
  const candidate = (prefixPart ? `${prefixPart}-${hash}` : `c-${hash}`).replace(/^-+|-+$/g, "");
  return candidate.slice(0, 32).replace(/-+$/g, "");
}

async function createClient(
  ctx: TestContext,
  adminToken: string,
  label: string,
  opts: {
    kind?: "public" | "confidential";
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    scopes?: string[];
    backchannelLogoutUri?: string;
    backchannelLogoutSessionRequired?: boolean;
    customCss?: string;
    tokenEndpointAuthMethod?: string;
  } = {},
): Promise<{ id: string; clientId: string; clientSecret?: string; redirectUri: string; remove: () => Promise<void> }> {
  const clientId = makeClientId(ctx, label);
  const redirectUri = opts.redirectUris?.[0] ?? `http://127.0.0.1:39999/cb/${clientId}`;
  const payload: Record<string, unknown> = {
    client_id: clientId,
    name: `Suite Client ${label}`,
    kind: opts.kind ?? "confidential",
    redirect_uris: opts.redirectUris ?? [redirectUri],
    post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [`http://127.0.0.1:39999/logout/${clientId}`],
    scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
    ...(opts.backchannelLogoutUri ? { backchannel_logout_uri: opts.backchannelLogoutUri } : {}),
    ...(opts.backchannelLogoutSessionRequired !== undefined
      ? { backchannel_logout_session_required: opts.backchannelLogoutSessionRequired }
      : {}),
    ...(opts.customCss ? { custom_css: opts.customCss } : {}),
    ...(opts.tokenEndpointAuthMethod ? { token_endpoint_auth_method: opts.tokenEndpointAuthMethod } : {}),
  };
  const res = await ctx.http.postJson("/v1/clients", payload, {
    useJar: false,
    headers: { authorization: `Bearer ${adminToken}` },
  });
  ctx.assert.equal(res.status, 201, `createClient(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createClient body");
  const id = typeof body.id === "string" ? body.id : clientId;
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : undefined;
  return {
    id,
    clientId,
    clientSecret,
    redirectUri,
    remove: async () => {
      await ctx.http.delete(`/v1/clients/${id}`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
    },
  };
}

async function createAgent(
  ctx: TestContext,
  adminToken: string,
  org: string,
  ownerAccountId: string,
  label: string,
): Promise<{ agentId: string; key: Es256KeyMaterial; keyId: string }> {
  const agentRes = await ctx.http.postJson(
    `/v1/orgs/${org}/agents`,
    { name: ctx.fixtures.prefix(label), description: `Test agent ${label}`, owner_account_id: ownerAccountId },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agentRes.status, 201, `createAgent status: ${agentRes.text}`);
  const agentBody = asRecord(agentRes.json, ctx, "createAgent body");
  const agentId = agentBody.id;
  ctx.assert.ok(typeof agentId === "string" && agentId.startsWith("agt_"), "agent id must start with agt_");

  const key = await generateEs256KeyPair(ctx.fixtures.prefix(`${label}-kid`));
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${org}/agents/${agentId}/keys`,
    { public_jwk: key.publicJwk, alg: "ES256", kid: key.kid },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201, `register agent key status: ${keyRes.text}`);
  const keyBody = asRecord(keyRes.json, ctx, "agent key body");
  const keyId = keyBody.id;
  ctx.assert.ok(typeof keyId === "string", "agent key id must be string");
  return { agentId, key, keyId };
}

async function createAgentGrant(
  ctx: TestContext,
  adminToken: string,
  org: string,
  agentId: string,
  accountId: string,
  scopes: string[],
  resource: string,
  expiresAt?: string,
): Promise<{ grantId: string; revoke: () => Promise<void> }> {
  const res = await ctx.http.postJson(
    `/v1/orgs/${org}/grants`,
    {
      agent_id: agentId,
      account_id: accountId,
      scopes,
      resource,
      ...(expiresAt ? { expires_at: expiresAt } : {}),
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `createAgentGrant status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createAgentGrant body");
  const grantId = body.id;
  ctx.assert.ok(typeof grantId === "string" && grantId.startsWith("grt_"), "grant id must start with grt_");
  return {
    grantId,
    revoke: async () => {
      await ctx.http.delete(`/v1/orgs/${org}/grants/${grantId}`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });
    },
  };
}

async function exchangeAgentGrant(
  ctx: TestContext,
  agentId: string,
  key: Es256KeyMaterial,
  grantId: string,
  opts: { scope?: string; resource?: string } = {},
): Promise<Record<string, unknown>> {
  const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
  const assertion = await signClientAssertion({
    clientId: agentId,
    tokenEndpoint: tokenUrl,
    privateKey: key.privateKey,
    kid: key.kid,
  });
  const form: Record<string, string> = {
    grant_type: "client_credentials",
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: assertion,
    authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
  };
  if (opts.scope) form.scope = opts.scope;
  if (opts.resource) form.resource = opts.resource;
  const res = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false });
  ctx.assert.equal(res.status, 200, `exchangeAgentGrant status: ${res.text}`);
  return asRecord(res.json, ctx, "exchangeAgentGrant token body");
}

function extractInteractionId(location: string | null, ctx: TestContext): string {
  ctx.assert.ok(location, "authorize redirect must include Location header");
  const url = new URL(location, ctx.baseUrl);
  const iid = url.searchParams.get("interaction");
  ctx.assert.ok(iid && iid.startsWith("int_"), `expected interaction param in ${location}`);
  return iid;
}

async function performAuthCodeFlow(
  ctx: TestContext,
  opts: {
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    acrValues?: string;
    totpSecret?: string;
    organization?: string;
  },
): Promise<{ accessToken: string; idToken: string; refreshToken?: string; tokenResponse: Record<string, unknown> }> {
  const pkce = generatePkce();
  const state = crypto.randomUUID();
  const nonce = crypto.randomUUID();

  const authParams = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: opts.organization ?? ctx.org,
  });
  if (opts.acrValues) {
    authParams.set("acr_values", opts.acrValues);
  }

  const authRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${authParams.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize expected 302, got ${authRes.status}: ${authRes.text}`);

  let codeUrlStr = authRes.location;
  ctx.assert.ok(codeUrlStr, "authorize must return Location");
  const parsedLoc = new URL(codeUrlStr, ctx.baseUrl);

  if (!parsedLoc.searchParams.has("code")) {
    const iid = extractInteractionId(codeUrlStr, ctx);
    const signInRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
      email: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
    let stepBody = asRecord(signInRes.json, ctx, "sign-in body");

    if (stepBody.mfa_required === true) {
      ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
      const mfaRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/mfa/verify`, {
        code: totpCode(opts.totpSecret),
        factor: "totp",
      });
      ctx.assert.equal(mfaRes.status, 200, `mfa/verify failed: ${mfaRes.text}`);
      stepBody = asRecord(mfaRes.json, ctx, "mfa/verify body");
    }

    if (stepBody.consent_required === true || !stepBody.redirect_to) {
      const consentRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/consent`, {
        decision: "allow",
      });
      ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
      stepBody = asRecord(consentRes.json, ctx, "consent body");
    }

    const redirectTo = stepBody.redirect_to;
    ctx.assert.ok(typeof redirectTo === "string", "sign-in/consent must return redirect_to");
    codeUrlStr = redirectTo;
  }

  const callbackUrl = new URL(codeUrlStr, ctx.baseUrl);
  const code = callbackUrl.searchParams.get("code");
  ctx.assert.ok(code, `expected authorization code in ${codeUrlStr}`);
  ctx.assert.equal(callbackUrl.searchParams.get("state"), state, "OAuth state mismatch");

  const tokenForm: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: opts.redirectUri,
    code_verifier: pkce.verifier,
  };
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else {
    tokenForm.client_id = opts.clientId;
  }

  const tokenRes = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, tokenForm, {
    useJar: false,
    headers,
  });
  ctx.assert.equal(tokenRes.status, 200, `token exchange failed: ${tokenRes.text}`);
  const tokenBody = asRecord(tokenRes.json, ctx, "token response");
  const accessToken = tokenBody.access_token;
  const idToken = tokenBody.id_token;
  ctx.assert.ok(typeof accessToken === "string", "missing access_token");
  ctx.assert.ok(typeof idToken === "string", "missing id_token");
  return {
    accessToken,
    idToken,
    refreshToken: typeof tokenBody.refresh_token === "string" ? tokenBody.refresh_token : undefined,
    tokenResponse: tokenBody,
  };
}

async function signInSessionCookie(
  ctx: TestContext,
  opts: { clientId: string; redirectUri: string; email: string; password: string; scope?: string },
): Promise<void> {
  const pkce = generatePkce();
  const state = crypto.randomUUID();
  const authParams = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: ctx.org,
  });
  const authRes = await ctx.http.get(`/t/${ctx.tenant}/oauth2/authorize?${authParams.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize status: ${authRes.text}`);
  const iid = extractInteractionId(authRes.location, ctx);
  const signInRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(signInRes.status, 200, `signInSessionCookie sign-in status: ${signInRes.text}`);
  ctx.assert.ok(ctx.http.jar.getCookie("monaca_session"), "monaca_session cookie must be set after sign-in");
}

async function pollUntil<T>(fn: () => Promise<T | null>, timeoutMs = 4000, intervalMs = 150): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val !== null) return val;
    await Bun.sleep(intervalMs);
  }
  const last = await fn();
  if (last !== null) return last;
  throw new Error(`pollUntil timed out after ${timeoutMs}ms`);
}

interface ParsedSseEvent {
  id?: string;
  event?: string;
  data: string;
}

async function readSseUntil(
  url: string,
  headers: Record<string, string>,
  predicate: (events: ParsedSseEvent[]) => boolean,
  onConnected?: () => Promise<void>,
  timeoutMs = 6000,
): Promise<{ status: number; contentType: string; events: ParsedSseEvent[] }> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const events: ParsedSseEvent[] = [];

  try {
    const res = await fetch(url, {
      headers: { accept: "text/event-stream", ...headers },
      signal: ac.signal,
    });
    const contentType = res.headers.get("content-type") ?? "";
    if (!res.ok || !res.body) {
      return { status: res.status, contentType, events };
    }

    if (onConnected) {
      await onConnected();
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const normalized = buffer.replace(/\r\n/g, "\n");
      const frames = normalized.split("\n\n");
      buffer = frames.pop() ?? "";
      for (const frame of frames) {
        if (!frame.trim()) continue;
        let id: string | undefined;
        let eventName: string | undefined;
        const dataLines: string[] = [];
        for (const line of frame.split("\n")) {
          if (line.startsWith(":")) continue;
          if (line.startsWith("id:")) id = line.slice(3).trim();
          else if (line.startsWith("event:")) eventName = line.slice(6).trim();
          else if (line.startsWith("data:")) dataLines.push(line.slice(5).trim());
        }
        if (dataLines.length > 0 || eventName || id) {
          events.push({ id, event: eventName, data: dataLines.join("\n") });
        }
      }
      if (predicate(events)) {
        ac.abort();
        break;
      }
    }
    return { status: res.status, contentType, events };
  } catch (err) {
    if (predicate(events)) {
      return { status: 200, contentType: "text/event-stream", events };
    }
    if (err instanceof Error && err.name === "AbortError") {
      return { status: 200, contentType: "text/event-stream", events };
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function getDiscovery(ctx: TestContext): Promise<Record<string, unknown>> {
  const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
  ctx.assert.equal(res.status, 200, `discovery failed: ${res.text}`);
  return asRecord(res.json, ctx, "discovery");
}

function assertHookRuleReceived(
  res: HttpResponse,
  ctx: TestContext,
  msg: string,
): Record<string, unknown> {
  ctx.assert.equal(res.status, 201, `${msg} status: ${res.text}`);
  return asRecord(res.json, ctx, msg);
}

// ---------------------------------------------------------------------------
// Exported M3 Tier 1 Test Suite (F20–F33, 5 positive tests per feature = 70)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // =========================================================================
  // F20: Cedar Policy Engine (@monaca/core Authorizer, R5-01)
  // =========================================================================
  {
    id: "T1-F20-01",
    name: "F20: Authorizer permits matching principal, action, and resource",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        `permit(principal == User::"alice", action == Action::"read", resource == Note::"n1");`,
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "User", id: "alice" }, attrs: {}, parents: [] },
          { uid: { type: "Note", id: "n1" }, attrs: {}, parents: [] },
        ]),
      );
      const decision = auth.isAuthorized!(
        JSON.stringify({
          principal: 'User::"alice"',
          action: 'Action::"read"',
          resource: 'Note::"n1"',
          context: {},
        }),
      );
      ctx.assert.ok(isCedarAllowed(decision), `Expected Cedar allow, got ${JSON.stringify(decision)}`);
    },
  },
  {
    id: "T1-F20-02",
    name: "F20: Authorizer evaluates entity attributes in permit when-clause",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        `permit(principal, action == Action::"invoke", resource) when { principal.department == "eng" && principal.clearance >= 3 && resource.tier == "internal" };`,
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "Agent", id: "agt_1" }, attrs: { department: "eng", clearance: 3 }, parents: [] },
          { uid: { type: "Tool", id: "list_notes" }, attrs: { tier: "internal" }, parents: [] },
        ]),
      );
      const decision = auth.isAuthorized!(
        JSON.stringify({
          principal: 'Agent::"agt_1"',
          action: 'Action::"invoke"',
          resource: 'Tool::"list_notes"',
          context: {},
        }),
      );
      ctx.assert.ok(isCedarAllowed(decision), `Expected attribute-based Cedar allow, got ${JSON.stringify(decision)}`);
    },
  },
  {
    id: "T1-F20-03",
    name: "F20: Authorizer evaluates request context fields in when-clause",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        `permit(principal, action == Action::"deploy", resource) when { context.acr == "urn:monaca:silver" && context.env == "staging" };`,
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "User", id: "bob" }, attrs: {}, parents: [] },
          { uid: { type: "Service", id: "billing" }, attrs: {}, parents: [] },
        ]),
      );
      const decision = auth.isAuthorized!(
        JSON.stringify({
          principal: 'User::"bob"',
          action: 'Action::"deploy"',
          resource: 'Service::"billing"',
          context: { acr: "urn:monaca:silver", env: "staging" },
        }),
      );
      ctx.assert.ok(isCedarAllowed(decision), `Expected context-based Cedar allow, got ${JSON.stringify(decision)}`);
    },
  },
  {
    id: "T1-F20-04",
    name: "F20: Authorizer evaluates multi-policy policy set across distinct actions",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        [
          `permit(principal == Agent::"agt_multi", action == Action::"list_notes", resource);`,
          `permit(principal == Agent::"agt_multi", action == Action::"delete_note", resource == Note::"draft_1");`,
        ].join("\n"),
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "Agent", id: "agt_multi" }, attrs: {}, parents: [] },
          { uid: { type: "Note", id: "draft_1" }, attrs: {}, parents: [] },
        ]),
      );
      const d1 = auth.isAuthorized!(
        JSON.stringify({
          principal: 'Agent::"agt_multi"',
          action: 'Action::"list_notes"',
          resource: 'Note::"draft_1"',
          context: {},
        }),
      );
      const d2 = auth.isAuthorized!(
        JSON.stringify({
          principal: 'Agent::"agt_multi"',
          action: 'Action::"delete_note"',
          resource: 'Note::"draft_1"',
          context: {},
        }),
      );
      ctx.assert.ok(isCedarAllowed(d1), "first policy in set must allow list_notes");
      ctx.assert.ok(isCedarAllowed(d2), "second policy in set must allow delete_note");
    },
  },
  {
    id: "T1-F20-05",
    name: "F20: Authorizer resolves hierarchical entity parent group membership via `in`",
    featureId: "F20",
    reqId: "R5-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        `permit(principal in Role::"auditor", action == Action::"inspect", resource in Org::"acme");`,
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "Role", id: "auditor" }, attrs: {}, parents: [] },
          { uid: { type: "User", id: "carol" }, attrs: {}, parents: [{ type: "Role", id: "auditor" }] },
          { uid: { type: "Org", id: "acme" }, attrs: {}, parents: [] },
          { uid: { type: "AuditLog", id: "chain" }, attrs: {}, parents: [{ type: "Org", id: "acme" }] },
        ]),
      );
      const decision = auth.isAuthorized!(
        JSON.stringify({
          principal: 'User::"carol"',
          action: 'Action::"inspect"',
          resource: 'AuditLog::"chain"',
          context: {},
        }),
      );
      ctx.assert.ok(isCedarAllowed(decision), `Expected hierarchical Cedar allow, got ${JSON.stringify(decision)}`);
    },
  },

  // =========================================================================
  // F21: Versioned Org Policies & Instance RBAC/ABAC (R5-02)
  // =========================================================================
  {
    id: "T1-F21-01",
    name: "F21: Create versioned Cedar policy via POST /v1/orgs/{org}/policies",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "pol-create");
      try {
        const cedarText = `permit(principal, action == Action::"read", resource);`;
        const res = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: cedarText },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(res.status, 201, `create policy status: ${res.text}`);
        const body = asRecord(res.json, ctx, "policy create");
        ctx.assert.ok(typeof body.id === "string" && body.id.length > 0, "policy id missing");
        ctx.assert.ok(typeof body.version === "number" && body.version >= 1, "policy version missing");
        ctx.assert.equal(body.cedar_text, cedarText, "cedar_text mismatch");
      } finally {
        await org.archive();
      }
    },
  },
  {
    id: "T1-F21-02",
    name: "F21: List and retrieve specific org policy version",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "pol-list");
      try {
        const c1 = `permit(principal, action == Action::"list_notes", resource);`;
        const c2 = `permit(principal, action == Action::"read_doc", resource);`;
        const r1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: c1 },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r1.status, 201, `v1 create status: ${r1.text}`);
        const r2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: c2 },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r2.status, 201, `v2 create status: ${r2.text}`);
        const v2 = asRecord(r2.json, ctx, "v2").version;
        ctx.assert.ok(typeof v2 === "number");

        const listRes = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/policies`, adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200, `list policies status: ${listRes.text}`);
        const listBody = asRecord(listRes.json, ctx, "list policies");
        const items = asArray(listBody.items, ctx, "policy items");
        ctx.assert.ok(items.length >= 2, "expected at least 2 policy versions");

        const getRes = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/policies/${v2}`, adminToken, { useJar: false });
        ctx.assert.equal(getRes.status, 200, `get policy version status: ${getRes.text}`);
        const getBody = asRecord(getRes.json, ctx, "get policy version");
        ctx.assert.equal(getBody.version, v2);
        ctx.assert.equal(getBody.cedar_text, c2);
      } finally {
        await org.archive();
      }
    },
  },
  {
    id: "T1-F21-03",
    name: "F21: Activate a policy version and rollback to prior version",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "pol-rollback");
      try {
        const r1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"v1_action", resource);` },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r1.status, 201);
        const v1 = asRecord(r1.json, ctx, "v1").version;
        ctx.assert.ok(typeof v1 === "number");

        const r2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"v2_action", resource);` },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r2.status, 201);
        const v2 = asRecord(r2.json, ctx, "v2").version;
        ctx.assert.ok(typeof v2 === "number");

        const actV2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${v2}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(actV2.status, 200, `activate v2 status: ${actV2.text}`);

        const rollback = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${v1}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rollback.status, 200, `rollback v1 status: ${rollback.text}`);
        const rbBody = asRecord(rollback.json, ctx, "rollback body");
        ctx.assert.equal(rbBody.version, v1, "active policy version must rollback to v1");
      } finally {
        await org.archive();
      }
    },
  },
  {
    id: "T1-F21-04",
    name: "F21: Dry-run instance-level ABAC evaluation via POST /v1/orgs/{org}/policies/evaluate",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "pol-eval");
      try {
        const policy = `permit(principal == Account::"acc_demo", action == Action::"read", resource == Resource::"doc_42") when { context.clearance == "high" };`;
        const createRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: policy, activate: true },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(createRes.status, 201);
        const version = asRecord(createRes.json, ctx, "create policy").version;
        await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${String(version)}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );

        const evalRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          {
            principal: 'Account::"acc_demo"',
            action: 'Action::"read"',
            resource: 'Resource::"doc_42"',
            context: { clearance: "high" },
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(evalRes.status, 200, `evaluate policy status: ${evalRes.text}`);
        const evalBody = asRecord(evalRes.json, ctx, "evaluate response");
        const allowed =
          evalBody.allowed === true ||
          (typeof evalBody.decision === "string" && evalBody.decision.toLowerCase() === "allow");
        ctx.assert.ok(allowed, `expected allow decision from evaluate, got ${evalRes.text}`);
      } finally {
        await org.archive();
      }
    },
  },
  {
    id: "T1-F21-05",
    name: "F21: Org policy changes append verifiable events to org audit chain",
    featureId: "F21",
    reqId: "R5-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "pol-audit");
      try {
        const createRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"audit_test", resource);` },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(createRes.status, 201);

        const auditRes = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/audit?limit=20`, adminToken, { useJar: false });
        ctx.assert.equal(auditRes.status, 200, `org audit status: ${auditRes.text}`);
        const items = asArray(asRecord(auditRes.json, ctx, "org audit").items, ctx, "audit items");
        const hasPolicyEvent = items.some((entry) => {
          const rec = entry as Record<string, unknown>;
          return typeof rec.action === "string" && rec.action.includes("policy");
        });
        ctx.assert.ok(hasPolicyEvent, "expected policy audit event in org audit chain");

        const verifyRes = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/audit/verify`, adminToken, { useJar: false });
        ctx.assert.equal(verifyRes.status, 200);
        ctx.assert.equal(asRecord(verifyRes.json, ctx, "verify").valid, true, "org audit chain must verify");
      } finally {
        await org.archive();
      }
    },
  },

  // =========================================================================
  // F22: API Keys (/v1/api-keys, mon_ prefix, scopes, rotation, audit, R5-04)
  // =========================================================================
  {
    id: "T1-F22-01",
    name: "F22: Create API key returns akey_ id and mon_ prefixed plaintext secret once",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("apikey-create"), scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(res.status, 201, `create api-key status: ${res.text}`);
      const body = asRecord(res.json, ctx, "api-key create");
      const id = body.id;
      ctx.assert.ok(typeof id === "string" && id.startsWith("akey_"), "api-key id must start with akey_");
      try {
        const plaintext = body.key ?? body.secret ?? body.token;
        ctx.assert.ok(typeof plaintext === "string" && plaintext.startsWith("mon_"), "plaintext key must start with mon_");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F22-02",
    name: "F22: Scoped API key authenticates Bearer requests within granted scopes",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("apikey-bearer"), scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(res.status, 201, `create api-key status: ${res.text}`);
      const body = asRecord(res.json, ctx, "api-key create");
      const id = String(body.id);
      const plaintext = String(body.key ?? body.secret ?? body.token);
      ctx.assert.ok(plaintext.startsWith("mon_"), "plaintext must start with mon_");

      try {
        const acctRes = await ctx.http.bearerGet("/v1/accounts?limit=5", plaintext, { useJar: false });
        ctx.assert.equal(acctRes.status, 200, `Bearer mon_ key GET /v1/accounts status: ${acctRes.text}`);
        const acctBody = asRecord(acctRes.json, ctx, "accounts list");
        ctx.assert.ok(Array.isArray(acctBody.items), "accounts items array expected");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F22-03",
    name: "F22: List API keys returns metadata without leaking plaintext secret",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const keyName = ctx.fixtures.prefix("apikey-list");
      const res = await ctx.http.postJson(
        "/v1/api-keys",
        { name: keyName, scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(res.status, 201);
      const body = asRecord(res.json, ctx, "api-key create");
      const id = String(body.id);
      const plaintext = String(body.key ?? body.secret ?? body.token);

      try {
        const listRes = await ctx.http.bearerGet("/v1/api-keys", adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200, `list api-keys status: ${listRes.text}`);
        ctx.assert.ok(!listRes.text.includes(plaintext), "GET /v1/api-keys must never leak plaintext secret");
        const items = asArray(asRecord(listRes.json, ctx, "api-keys list").items, ctx, "items");
        const found = items.find((item) => (item as Record<string, unknown>).id === id) as Record<string, unknown> | undefined;
        ctx.assert.ok(found, "created api key must appear in list");
        ctx.assert.equal(found.name, keyName);
      } finally {
        await ctx.http.delete(`/v1/api-keys/${id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F22-04",
    name: "F22: Rotate API key issues new mon_ secret that immediately authenticates",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("apikey-rotate"), scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(res.status, 201);
      const body = asRecord(res.json, ctx, "api-key create");
      const id = String(body.id);
      const oldKey = String(body.key ?? body.secret ?? body.token);

      try {
        const rotRes = await ctx.http.postJson(
          `/v1/api-keys/${id}/rotate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rotRes.status, 200, `rotate api-key status: ${rotRes.text}`);
        const rotBody = asRecord(rotRes.json, ctx, "rotate body");
        const newKey = String(rotBody.key ?? rotBody.secret ?? rotBody.token);
        ctx.assert.ok(newKey.startsWith("mon_"), "rotated key must start with mon_");
        ctx.assert.notEqual(newKey, oldKey, "rotated key must differ from prior key");

        const readRes = await ctx.http.bearerGet("/v1/orgs", newKey, { useJar: false });
        ctx.assert.equal(readRes.status, 200, `rotated key Bearer auth failed: ${readRes.text}`);
      } finally {
        await ctx.http.delete(`/v1/api-keys/${id}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F22-05",
    name: "F22: API key lifecycle events are recorded on the tenant audit chain",
    featureId: "F22",
    reqId: "R5-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const res = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("apikey-audit"), scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(res.status, 201);
      const id = String(asRecord(res.json, ctx, "create").id);
      await ctx.http.delete(`/v1/api-keys/${id}`, {
        useJar: false,
        headers: { authorization: `Bearer ${adminToken}` },
      });

      const auditRes = await ctx.http.bearerGet("/v1/audit?action_prefix=api_key&limit=20", adminToken, {
        useJar: false,
      });
      ctx.assert.equal(auditRes.status, 200, `tenant audit status: ${auditRes.text}`);
      const items = asArray(asRecord(auditRes.json, ctx, "audit").items, ctx, "audit items");
      ctx.assert.ok(items.length >= 1, "expected api_key.* audit events in tenant audit chain");
    },
  },

  // =========================================================================
  // F23: User Self-Service Grant Consent Flow (R6-03)
  // =========================================================================
  {
    id: "T1-F23-01",
    name: "F23: Signed-in non-admin user consents to an agent grant via /t/{tenant}/account/grants",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grant-consent-1");
      const client = await createClient(ctx, adminToken, "grant-ui-1", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "grant-agt-1");
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grantRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource,
        });
        ctx.assert.ok(grantRes.status === 200 || grantRes.status === 201, `self-service grant status: ${grantRes.text}`);
        const grantBody = asRecord(grantRes.json, ctx, "self-service grant");
        ctx.assert.ok(typeof grantBody.id === "string" && grantBody.id.startsWith("grt_"), "expected grt_ id");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F23-02",
    name: "F23: Authenticated user lists active grants via GET /t/{tenant}/account/grants",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grant-list");
      const client = await createClient(ctx, adminToken, "grant-ui-list", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "grant-agt-list");
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const createRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource: `${ctx.baseUrl}/mcp/demo`,
        });
        ctx.assert.ok(createRes.status === 200 || createRes.status === 201);
        const grantId = String(asRecord(createRes.json, ctx, "grant").id);

        const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/grants`);
        ctx.assert.equal(listRes.status, 200, `list account grants status: ${listRes.text}`);
        const items = asArray(asRecord(listRes.json, ctx, "account grants").items, ctx, "items");
        const found = items.some((g) => (g as Record<string, unknown>).id === grantId);
        ctx.assert.ok(found, `expected grant ${grantId} in /account/grants list`);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F23-03",
    name: "F23: Authenticated user inspects a specific grant via GET /t/{tenant}/account/grants/{grant}",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grant-inspect");
      const client = await createClient(ctx, adminToken, "grant-ui-inspect", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "grant-agt-inspect");
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const resource = `${ctx.baseUrl}/mcp/demo`;
        const createRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource,
        });
        ctx.assert.ok(createRes.status === 200 || createRes.status === 201);
        const grantId = String(asRecord(createRes.json, ctx, "grant").id);

        const inspectRes = await ctx.http.get(`/t/${ctx.tenant}/account/grants/${grantId}`);
        ctx.assert.equal(inspectRes.status, 200, `inspect grant status: ${inspectRes.text}`);
        const detail = asRecord(inspectRes.json, ctx, "grant detail");
        ctx.assert.equal(detail.id, grantId);
        ctx.assert.equal(detail.agent_id, agent.agentId);
        ctx.assert.equal(detail.resource, resource);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F23-04",
    name: "F23: User-consented grant enables agent private_key_jwt exchange for delegated token",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grant-exch");
      const client = await createClient(ctx, adminToken, "grant-ui-exch", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "grant-agt-exch");
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const resource = `${ctx.baseUrl}/mcp/demo`;
        const createRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource,
        });
        ctx.assert.ok(createRes.status === 200 || createRes.status === 201);
        const grantId = String(asRecord(createRes.json, ctx, "grant").id);

        const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grantId, {
          scope: "tools:read",
          resource,
        });
        const { payload } = decodeJwtParts(String(tok.access_token), ctx);
        ctx.assert.equal(payload.sub, acct.id);
        ctx.assert.equal(payload.grant_id, grantId);
        ctx.assert.equal(asRecord(payload.act, ctx, "act").sub, agent.agentId);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F23-05",
    name: "F23: Authenticated user self-revokes grant via DELETE /t/{tenant}/account/grants/{grant}",
    featureId: "F23",
    reqId: "R6-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grant-revoke");
      const client = await createClient(ctx, adminToken, "grant-ui-revoke", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "grant-agt-rev");
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const createRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource: `${ctx.baseUrl}/mcp/demo`,
        });
        ctx.assert.ok(createRes.status === 200 || createRes.status === 201);
        const grantId = String(asRecord(createRes.json, ctx, "grant").id);

        const delRes = await ctx.http.delete(`/t/${ctx.tenant}/account/grants/${grantId}`);
        ctx.assert.equal(delRes.status, 204, `self-revoke grant status: ${delRes.text}`);

        const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/grants`);
        ctx.assert.equal(listRes.status, 200);
        const items = asArray(asRecord(listRes.json, ctx, "grants").items, ctx, "items");
        const stillActive = items.some((g) => {
          const rec = g as Record<string, unknown>;
          return rec.id === grantId && !rec.revoked_at;
        });
        ctx.assert.ok(!stillActive, "revoked grant must no longer be active in user grant list");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F24: CIBA Human-in-the-Loop Approval (R6-02)
  // =========================================================================
  {
    id: "T1-F24-01",
    name: "F24: Discovery metadata advertises CIBA endpoint, poll delivery mode, and ciba grant type",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const disco = await getDiscovery(ctx);
      ctx.assert.equal(
        disco.backchannel_authentication_endpoint,
        `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`,
      );
      const modes = asArray(disco.backchannel_token_delivery_modes_supported, ctx, "delivery modes");
      ctx.assert.includesItem(modes, "poll");
      const grants = asArray(disco.grant_types_supported, ctx, "grant_types_supported");
      ctx.assert.includesItem(grants, "urn:openid:params:grant-type:ciba");
    },
  },
  {
    id: "T1-F24-02",
    name: "F24: POST /t/{tenant}/oauth2/bc-authorize creates pending approval and returns auth_req_id",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ciba-init");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ciba-agt-init");
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: bcUrl,
          privateKey: agent.key.privateKey,
          kid: agent.key.kid,
        });
        const res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            login_hint: acct.email,
            scope: "tools:read",
            binding_message: "Approve tool access #101",
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(res.status, 200, `bc-authorize status: ${res.text}`);
        const body = asRecord(res.json, ctx, "bc-authorize response");
        ctx.assert.ok(typeof body.auth_req_id === "string" && body.auth_req_id.length > 0, "auth_req_id missing");
        ctx.assert.ok(typeof body.expires_in === "number" && body.expires_in > 0, "expires_in missing");
        ctx.assert.ok(typeof body.interval === "number" && body.interval >= 1, "interval missing");
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F24-03",
    name: "F24: Signed-in user sees pending apr_ approval with binding_message",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ciba-list");
      const client = await createClient(ctx, adminToken, "ciba-ui-list", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ciba-agt-list");
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const assertion = await signClientAssertion({
          clientId: agent.agentId,
          tokenEndpoint: bcUrl,
          privateKey: agent.key.privateKey,
          kid: agent.key.kid,
        });
        const bindingMessage = `Transfer #${crypto.randomUUID().slice(0, 8)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            login_hint: acct.email,
            scope: "tools:read",
            binding_message: bindingMessage,
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200);

        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200, `list approvals status: ${listRes.text}`);
        const items = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items");
        const hit = items.find(
          (item) => (item as Record<string, unknown>).binding_message === bindingMessage,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(hit, "pending approval with binding_message must be listed");
        ctx.assert.ok(typeof hit.id === "string" && hit.id.startsWith("apr_"), "approval id must start with apr_");
        ctx.assert.equal(hit.state, "pending");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F24-04",
    name: "F24: Full CIBA flow — pending poll, user approval of apr_, and delegated token issuance",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ciba-flow");
      const client = await createClient(ctx, adminToken, "ciba-ui-flow", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ciba-agt-flow");
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const bindingMessage = `Approve CIBA ${crypto.randomUUID().slice(0, 6)}`;

        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: bcUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
            login_hint: acct.email,
            scope: "tools:read",
            binding_message: bindingMessage,
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200);
        const authReqId = String(asRecord(bcRes.json, ctx, "bcRes").auth_req_id);

        // Initial poll before approval returns authorization_pending
        const pendingPoll = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: authReqId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.tokenError(pendingPoll, 400, "authorization_pending");

        // User signs in and approves apr_
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200);
        const items = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items");
        const apr = items.find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMessage,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string");

        const approveRes = await ctx.http.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});
        ctx.assert.equal(approveRes.status, 200, `approve status: ${approveRes.text}`);

        // Respect polling interval before final poll
        const intervalSecs = Number(asRecord(bcRes.json, ctx, "bc").interval ?? 1);
        await Bun.sleep(Math.min(intervalSecs, 2) * 1000 + 100);

        const finalPoll = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: authReqId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.equal(finalPoll.status, 200, `CIBA approved poll failed: ${finalPoll.text}`);
        const tokenBody = asRecord(finalPoll.json, ctx, "CIBA token");
        const { payload } = decodeJwtParts(String(tokenBody.access_token), ctx);
        ctx.assert.equal(payload.sub, acct.id);
        ctx.assert.equal(asRecord(payload.act, ctx, "act").sub, agent.agentId);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F24-05",
    name: "F24: CIBA approval and delegated token issuance emit verifiable org audit events",
    featureId: "F24",
    reqId: "R6-02",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ciba-audit");
      const client = await createClient(ctx, adminToken, "ciba-ui-audit", { kind: "public" });
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ciba-agt-audit");
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const bindingMessage = `Audit CIBA ${crypto.randomUUID().slice(0, 6)}`;

        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: bcUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
            login_hint: acct.email,
            scope: "tools:read",
            binding_message: bindingMessage,
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200);
        const authReqId = String(asRecord(bcRes.json, ctx, "bc").auth_req_id);

        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const listRes = await ctx.http.get(`/t/${ctx.tenant}/account/approvals`);
        const items = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items");
        const apr = items.find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMessage,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string");
        await ctx.http.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});

        const pollRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: authReqId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.equal(pollRes.status, 200);
        const grantId = decodeJwtParts(String(asRecord(pollRes.json, ctx, "tok").access_token), ctx).payload.grant_id;
        ctx.assert.ok(typeof grantId === "string");

        const auditRes = await ctx.http.bearerGet(
          `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grantId)}`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(auditRes.status, 200);
        const auditItems = asArray(asRecord(auditRes.json, ctx, "audit").items, ctx, "items");
        ctx.assert.ok(auditItems.length >= 1, "expected CIBA grant audit records");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F25: RFC 8693 Multi-Hop Token Exchange & Attenuation (R6-01)
  // =========================================================================
  {
    id: "T1-F25-01",
    name: "F25: Discovery metadata advertises RFC 8693 token-exchange grant type",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const disco = await getDiscovery(ctx);
      const grants = asArray(disco.grant_types_supported, ctx, "grant_types_supported");
      ctx.assert.includesItem(grants, "urn:ietf:params:oauth:grant-type:token-exchange");
    },
  },
  {
    id: "T1-F25-02",
    name: "F25: Single-hop RFC 8693 token exchange produces nested act chain",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "tx-nest");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-a-nest");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-b-nest");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agentA.agentId, acct.id, ["tools:read"], resource);
        try {
          const t1 = await exchangeAgentGrant(ctx, agentA.agentId, agentA.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: String(t1.access_token),
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: await signClientAssertion({
                clientId: agentB.agentId,
                tokenEndpoint: tokenUrl,
                privateKey: agentB.key.privateKey,
                kid: agentB.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t2Res.status, 200, `RFC 8693 exchange status: ${t2Res.text}`);
          const t2Body = asRecord(t2Res.json, ctx, "t2 response");
          const { payload } = decodeJwtParts(String(t2Body.access_token), ctx);
          ctx.assert.equal(payload.sub, acct.id);
          ctx.assert.equal(payload.grant_id, grant.grantId);
          const act1 = asRecord(payload.act, ctx, "act");
          ctx.assert.equal(act1.sub, agentB.agentId);
          const act2 = asRecord(act1.act, ctx, "nested act");
          ctx.assert.equal(act2.sub, agentA.agentId);
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F25-03",
    name: "F25: RFC 8693 exchange enforces monotonic scope attenuation to strict subset",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "tx-atten");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-a-atten");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-b-atten");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agentA.agentId,
          acct.id,
          ["tools:read", "tools:write"],
          resource,
        );
        try {
          const t1 = await exchangeAgentGrant(ctx, agentA.agentId, agentA.key, grant.grantId, {
            scope: "tools:read tools:write",
            resource,
          });
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: String(t1.access_token),
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: await signClientAssertion({
                clientId: agentB.agentId,
                tokenEndpoint: tokenUrl,
                privateKey: agentB.key.privateKey,
                kid: agentB.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t2Res.status, 200, `attenuated exchange status: ${t2Res.text}`);
          const t2Body = asRecord(t2Res.json, ctx, "t2 body");
          const { payload } = decodeJwtParts(String(t2Body.access_token), ctx);
          const scopes = asArray(payload.scope, ctx, "scope array");
          ctx.assert.equal(scopes.length, 1);
          ctx.assert.equal(scopes[0], "tools:read");
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F25-04",
    name: "F25: Child token expiry from RFC 8693 exchange is bounded by parent token expiry",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "tx-exp");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-a-exp");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-b-exp");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agentA.agentId, acct.id, ["tools:read"], resource);
        try {
          const t1 = await exchangeAgentGrant(ctx, agentA.agentId, agentA.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const p1 = decodeJwtParts(String(t1.access_token), ctx).payload;
          ctx.assert.ok(typeof p1.exp === "number");
          await Bun.sleep(1100);

          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: String(t1.access_token),
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: await signClientAssertion({
                clientId: agentB.agentId,
                tokenEndpoint: tokenUrl,
                privateKey: agentB.key.privateKey,
                kid: agentB.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t2Res.status, 200);
          const p2 = decodeJwtParts(String(asRecord(t2Res.json, ctx, "t2").access_token), ctx).payload;
          ctx.assert.ok(typeof p2.exp === "number");
          ctx.assert.ok(p2.exp <= p1.exp, `child exp ${p2.exp} must be <= parent exp ${p1.exp}`);
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F25-05",
    name: "F25: Multi-hop chain (A -> B -> C) persists delegations and builds 3-level act chain",
    featureId: "F25",
    reqId: "R6-01",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "tx-3hop");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-a-3");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-b-3");
        const agentC = await createAgent(ctx, adminToken, ctx.org, acct.id, "tx-c-3");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agentA.agentId,
          acct.id,
          ["tools:read", "tools:write"],
          resource,
        );
        try {
          const t1 = await exchangeAgentGrant(ctx, agentA.agentId, agentA.key, grant.grantId, {
            scope: "tools:read tools:write",
            resource,
          });
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;

          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: String(t1.access_token),
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: await signClientAssertion({
                clientId: agentB.agentId,
                tokenEndpoint: tokenUrl,
                privateKey: agentB.key.privateKey,
                kid: agentB.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t2Res.status, 200);
          const t2 = String(asRecord(t2Res.json, ctx, "t2").access_token);

          const t3Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: t2,
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "tools:read",
              resource,
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: await signClientAssertion({
                clientId: agentC.agentId,
                tokenEndpoint: tokenUrl,
                privateKey: agentC.key.privateKey,
                kid: agentC.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t3Res.status, 200, `3-hop exchange status: ${t3Res.text}`);
          const p3 = decodeJwtParts(String(asRecord(t3Res.json, ctx, "t3").access_token), ctx).payload;
          const actC = asRecord(p3.act, ctx, "act C");
          const actB = asRecord(actC.act, ctx, "act B");
          const actA = asRecord(actB.act, ctx, "act A");
          ctx.assert.equal(actC.sub, agentC.agentId);
          ctx.assert.equal(actB.sub, agentB.agentId);
          ctx.assert.equal(actA.sub, agentA.agentId);

          const delRes = await ctx.http.bearerGet(
            `/v1/orgs/${ctx.org}/delegations?grant_id=${encodeURIComponent(grant.grantId)}`,
            adminToken,
            { useJar: false },
          );
          ctx.assert.equal(delRes.status, 200, `delegations list status: ${delRes.text}`);
          const delItems = asArray(asRecord(delRes.json, ctx, "delegations").items, ctx, "items");
          ctx.assert.ok(delItems.length >= 2, "expected >=2 delegation rows persisted");
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F26: Grant Revocation SSE Stream & @monaca/core Push (R6-04)
  // =========================================================================
  {
    id: "T1-F26-01",
    name: "F26: GET /internal/revocations/stream emits grant revocation SSE event upon grant delete",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "sse-live");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "sse-agt-live");
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agent.agentId,
          acct.id,
          ["tools:read"],
          `${ctx.baseUrl}/mcp/demo`,
        );

        const sseUrl = ctx.http.resolveUrl("/internal/revocations/stream");
        const result = await readSseUntil(
          sseUrl,
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant.grantId)),
          async () => {
            await grant.revoke();
          },
          6000,
        );
        ctx.assert.equal(result.status, 200, "SSE stream must return 200");
        ctx.assert.includes(result.contentType.toLowerCase(), "text/event-stream");
        ctx.assert.ok(
          result.events.some((e) => e.data.includes(grant.grantId)),
          `expected SSE event containing ${grant.grantId}`,
        );
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F26-02",
    name: "F26: Reconnecting to /internal/revocations/stream?since= replays missed revocation events",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "sse-catchup");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "sse-agt-catch");
        const grant1 = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agent.agentId,
          acct.id,
          ["tools:read"],
          `${ctx.baseUrl}/mcp/demo`,
        );
        const grant2 = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agent.agentId,
          acct.id,
          ["tools:read"],
          `${ctx.baseUrl}/mcp/demo`,
        );

        const sseUrl = ctx.http.resolveUrl("/internal/revocations/stream");
        const first = await readSseUntil(
          sseUrl,
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant1.grantId)),
          async () => {
            await grant1.revoke();
          },
          5000,
        );
        const cursorEvt = first.events.find((e) => e.data.includes(grant1.grantId));
        const cursorId = cursorEvt?.id;
        ctx.assert.ok(typeof cursorId === "string" && cursorId.length > 0, "first SSE revocation event must carry id cursor");

        // Revoke grant2 while disconnected
        await grant2.revoke();

        const replay = await readSseUntil(
          `${sseUrl}?since=${encodeURIComponent(cursorId)}`,
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant2.grantId)),
          undefined,
          5000,
        );
        ctx.assert.equal(replay.status, 200);
        ctx.assert.ok(
          replay.events.some((e) => e.data.includes(grant2.grantId)),
          "expected cursor catch-up to replay grant2 revocation",
        );
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F26-03",
    name: "F26: @monaca/core Verifier.setRevokedGrants rejects previously valid delegated token",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const Verifier = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.hasRevokedGrantsMethod || !Verifier) {
        ctx.skip("Verifier.setRevokedGrants not available in @monaca/core");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "core-rev");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "core-agt-rev");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksRes.status, 200);

          const issuer = `${ctx.baseUrl}/t/${ctx.tenant}`;
          const verifier = new Verifier();
          verifier.setKeys(issuer, jwksRes.text);
          const verified = verifier.verifyAccessToken(String(tok.access_token), { issuer, audience: resource });
          ctx.assert.equal(verified.grantId, grant.grantId);

          verifier.setRevokedGrants!([grant.grantId]);
          await ctx.assert.throwsAsync(
            async () => verifier.verifyAccessToken(String(tok.access_token), { issuer, audience: resource }),
            "revoked grant token must fail verification immediately",
          );
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F26-04",
    name: "F26: @monaca/core Verifier.setRevokedGrants preserves verification for unrelated grants",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const Verifier = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.hasRevokedGrantsMethod || !Verifier) {
        ctx.skip("Verifier.setRevokedGrants not available in @monaca/core");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "core-keep");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "core-agt-keep");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grantKeep = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        const grantOther = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grantKeep.grantId, {
            scope: "tools:read",
            resource,
          });
          const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksRes.status, 200);

          const issuer = `${ctx.baseUrl}/t/${ctx.tenant}`;
          const verifier = new Verifier();
          verifier.setKeys(issuer, jwksRes.text);
          verifier.setRevokedGrants!([grantOther.grantId]);

          const verified = verifier.verifyAccessToken(String(tok.access_token), { issuer, audience: resource });
          ctx.assert.equal(verified.grantId, grantKeep.grantId);
        } finally {
          await grantKeep.revoke();
          await grantOther.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F26-05",
    name: "F26: Revoking grant propagates to /mcp/demo gateway verifier for immediate containment",
    featureId: "F26",
    reqId: "R6-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "mcp-containment");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "mcp-agt-contain");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
          scope: "tools:read",
          resource,
        });
        const accessToken = String(tok.access_token);

        const okCall = await ctx.http.postJson(
          "/mcp/demo",
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
          {
            useJar: false,
            headers: {
              authorization: `Bearer ${accessToken}`,
              accept: "application/json, text/event-stream",
            },
          },
        );
        ctx.assert.equal(okCall.status, 200, `initial MCP call failed: ${okCall.text}`);

        await grant.revoke();

        const rejectedRes = await pollUntil(async () => {
          const res = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            {
              useJar: false,
              headers: {
                authorization: `Bearer ${accessToken}`,
                accept: "application/json, text/event-stream",
              },
            },
          );
          return res.status === 401 ? res : null;
        }, 5000, 150);
        ctx.assert.bearerChallenge(rejectedRes, 401, "invalid_token");
      } finally {
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F27: Workload Identity Federation (RFC 7523 jwt-bearer, R4-06)
  // =========================================================================
  {
    id: "T1-F27-01",
    name: "F27: Register and list workload identity federation trust rule for an agent",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "wif-crud");
      const extKey = await generateEs256KeyPair("wif-kid-1");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "wif-agt-crud");
        agentId = agent.agentId;
        const jwksUri = `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`;
        const res = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: "https://ci.example.invalid",
            jwks_uri: jwksUri,
            audience: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
            subject_pattern: "repo:monaca/core:*",
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(res.status, 201, `create federation rule status: ${res.text}`);
        ruleId = String(asRecord(res.json, ctx, "rule").id);

        const listRes = await ctx.http.bearerGet(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(listRes.status, 200);
        const items = asArray(asRecord(listRes.json, ctx, "rules").items, ctx, "items");
        ctx.assert.ok(items.some((r) => (r as Record<string, unknown>).id === ruleId));
      } finally {
        if (ruleId && agentId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentId}/federation/${ruleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F27-02",
    name: "F27: Exchange external ES256 workload JWT (jwt-bearer) for delegated agent token",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "wif-exch");
      const extKey = await generateEs256KeyPair("wif-kid-2");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "wif-agt-exch");
        agentId = agent.agentId;
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const extIssuer = `https://workload-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const jwksUri = `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: jwksUri,
              audience: tokenUrl,
              subject_pattern: "system:serviceaccount:prod:runner",
              scopes: ["tools:read"],
              resource,
              grant_id: grant.grantId,
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(ruleRes.status, 201);
          ruleId = String(asRecord(ruleRes.json, ctx, "rule").id);

          const extJwt = await new SignJWT({ sub: "system:serviceaccount:prod:runner" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);

          const tokRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: extJwt,
              scope: "tools:read",
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(tokRes.status, 200, `jwt-bearer exchange status: ${tokRes.text}`);
          const { payload } = decodeJwtParts(String(asRecord(tokRes.json, ctx, "tok").access_token), ctx);
          ctx.assert.equal(asRecord(payload.act, ctx, "act").sub, agent.agentId);
          ctx.assert.equal(payload.sub, acct.id);
        } finally {
          if (ruleId && agentId) {
            await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentId}/federation/${ruleId}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F27-03",
    name: "F27: Workload federation matches wildcard subject_pattern across CI branches",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "wif-glob");
      const extKey = await generateEs256KeyPair("wif-kid-3");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "wif-agt-glob");
        agentId = agent.agentId;
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const extIssuer = `https://gha-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks`,
              audience: tokenUrl,
              subject_pattern: "repo:acme/*:ref:refs/heads/main",
              scopes: ["tools:read"],
              resource,
              grant_id: grant.grantId,
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(ruleRes.status, 201);
          ruleId = String(asRecord(ruleRes.json, ctx, "rule").id);

          const extJwt = await new SignJWT({ sub: "repo:acme/monaca:ref:refs/heads/main" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);

          const tokRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: extJwt,
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(tokRes.status, 200, `wildcard jwt-bearer failed: ${tokRes.text}`);
        } finally {
          if (ruleId && agentId) {
            await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentId}/federation/${ruleId}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F27-04",
    name: "F27: Workload jwt-bearer exchange narrows scope and binds resource audience",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "wif-scope");
      const extKey = await generateEs256KeyPair("wif-kid-4");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "wif-agt-scope");
        agentId = agent.agentId;
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agent.agentId,
          acct.id,
          ["tools:read", "tools:write"],
          resource,
        );
        try {
          const extIssuer = `https://scope-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/jwks`,
              audience: tokenUrl,
              subject_pattern: "job:nightly",
              scopes: ["tools:read", "tools:write"],
              resource,
              grant_id: grant.grantId,
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(ruleRes.status, 201);
          ruleId = String(asRecord(ruleRes.json, ctx, "rule").id);

          const extJwt = await new SignJWT({ sub: "job:nightly" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);

          const tokRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: extJwt,
              scope: "tools:read",
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(tokRes.status, 200);
          const { payload } = decodeJwtParts(String(asRecord(tokRes.json, ctx, "tok").access_token), ctx);
          ctx.assert.equal(payload.aud, resource);
          const scopes = asArray(payload.scope, ctx, "scope");
          ctx.assert.equal(scopes.length, 1);
          ctx.assert.equal(scopes[0], "tools:read");
        } finally {
          if (ruleId && agentId) {
            await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentId}/federation/${ruleId}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F27-05",
    name: "F27: Delete workload federation rule (204) and audit federation lifecycle",
    featureId: "F27",
    reqId: "R4-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "wif-del");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "wif-agt-del");
        const createRes = await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation`,
          {
            issuer: "https://del.example.invalid",
            jwks_uri: "https://del.example.invalid/.well-known/jwks.json",
            audience: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
            subject_pattern: "sa:delete-test",
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(createRes.status, 201);
        const ruleId = String(asRecord(createRes.json, ctx, "rule").id);

        const delRes = await ctx.http.delete(
          `/v1/orgs/${ctx.org}/agents/${agent.agentId}/federation/${ruleId}`,
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(delRes.status, 204, `delete federation rule status: ${delRes.text}`);

        const auditRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit?limit=20`, adminToken, { useJar: false });
        ctx.assert.equal(auditRes.status, 200);
        const items = asArray(asRecord(auditRes.json, ctx, "audit").items, ctx, "items");
        ctx.assert.ok(
          items.some((e) => String((e as Record<string, unknown>).action ?? "").includes("federation")),
          "expected federation audit event",
        );
      } finally {
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F28: Back-Channel Logout 1.0 (R1-04)
  // =========================================================================
  {
    id: "T1-F28-01",
    name: "F28: Discovery advertises backchannel_logout_supported and session support",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const disco = await getDiscovery(ctx);
      ctx.assert.equal(disco.backchannel_logout_supported, true);
      ctx.assert.equal(disco.backchannel_logout_session_supported, true);
    },
  },
  {
    id: "T1-F28-02",
    name: "F28: Register client with backchannel_logout_uri and session requirement",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const bclUri = `${receivers.baseUrl}/bcl`;
      const client = await createClient(ctx, adminToken, "bcl-reg", {
        backchannelLogoutUri: bclUri,
        backchannelLogoutSessionRequired: true,
      });
      try {
        const getRes = await ctx.http.bearerGet(`/v1/clients/${client.id}`, adminToken, { useJar: false });
        ctx.assert.equal(getRes.status, 200);
        const body = asRecord(getRes.json, ctx, "client detail");
        ctx.assert.equal(body.backchannel_logout_uri, bclUri);
        ctx.assert.equal(body.backchannel_logout_session_required, true);
      } finally {
        await client.remove();
      }
    },
  },
  {
    id: "T1-F28-03",
    name: "F28: End-session dispatches valid signed logout_token to client backchannel_logout_uri",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "bcl-end");
      const client = await createClient(ctx, adminToken, "bcl-rp-end", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
        });
        const tokens = await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const endRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(tokens.idToken)}`,
        );
        ctx.assert.ok(endRes.status === 200 || endRes.status === 302, `end-session status: ${endRes.status}`);

        const reqs = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          const verifiedHit = items.find((r) => r.verified === true && r.meta?.sub === acct.id);
          return verifiedHit ?? null;
        });
        ctx.assert.equal(reqs.verified, true);
        ctx.assert.ok(typeof reqs.meta?.jti === "string" && reqs.meta.jti.length > 0, "logout_token jti missing");
        ctx.assert.ok(typeof reqs.meta?.sid === "string" && reqs.meta.sid.length > 0, "logout_token sid missing");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F28-04",
    name: "F28: Admin session kick dispatches signed logout_token to /bcl",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "bcl-kick");
      const client = await createClient(ctx, adminToken, "bcl-rp-kick", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
        });
        await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const sessRes = await ctx.http.bearerGet(`/v1/accounts/${acct.id}/sessions`, adminToken, { useJar: false });
        ctx.assert.equal(sessRes.status, 200);
        const sessItems = asArray(asRecord(sessRes.json, ctx, "sessions").items, ctx, "items");
        ctx.assert.ok(sessItems.length >= 1, "expected active session");
        const firstSession = sessItems[0] as Record<string, unknown>;
        const sessionId = String(firstSession.id);

        const kickRes = await ctx.http.delete(`/v1/accounts/${acct.id}/sessions/${sessionId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(kickRes.status, 204, `admin session kick status: ${kickRes.text}`);

        const reqHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          return items.find((r) => r.verified === true && r.meta?.sub === acct.id) ?? null;
        });
        ctx.assert.equal(reqHit.verified, true);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F28-05",
    name: "F28: Multi-RP back-channel logout delivers distinct logout_tokens to each RP",
    featureId: "F28",
    reqId: "R1-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "bcl-multi");
      const client1 = await createClient(ctx, adminToken, "bcl-rp-1", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      const client2 = await createClient(ctx, adminToken, "bcl-rp-2", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
          },
        });
        const tok1 = await performAuthCodeFlow(ctx, {
          clientId: client1.clientId,
          clientSecret: client1.clientSecret,
          redirectUri: client1.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        // Second RP reuses active session cookie (silent SSO)
        const pkce2 = generatePkce();
        const state2 = crypto.randomUUID();
        const auth2 = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client2.clientId,
            redirect_uri: client2.redirectUri,
            scope: "openid profile email",
            state: state2,
            code_challenge: pkce2.challenge,
            code_challenge_method: "S256",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(auth2.status, 302);
        const code2 = new URL(auth2.location!, ctx.baseUrl).searchParams.get("code");
        ctx.assert.ok(code2, "expected silent code for RP2");

        const endRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(tok1.idToken)}`,
        );
        ctx.assert.ok(endRes.status === 200 || endRes.status === 302);

        const hits = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          const verified = items.filter((r) => r.verified === true && r.meta?.sub === acct.id);
          return verified.length >= 2 ? verified : null;
        });
        const jtis = new Set(hits.map((h) => String(h.meta?.jti ?? "")));
        ctx.assert.ok(jtis.size >= 2, "each RP must receive a distinct logout_token jti");
      } finally {
        await client2.remove();
        await client1.remove();
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F29: Step-Up Authentication (acr_values, acr, amr, R1-05)
  // =========================================================================
  {
    id: "T1-F29-01",
    name: "F29: Discovery advertises acr_values_supported and acr/amr claims",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const disco = await getDiscovery(ctx);
      const acrs = asArray(disco.acr_values_supported, ctx, "acr_values_supported");
      ctx.assert.includesItem(acrs, "urn:monaca:bronze");
      ctx.assert.includesItem(acrs, "urn:monaca:silver");
      const claims = asArray(disco.claims_supported, ctx, "claims_supported");
      ctx.assert.includesItem(claims, "acr");
      ctx.assert.includesItem(claims, "amr");
    },
  },
  {
    id: "T1-F29-02",
    name: "F29: Password-only sign-in emits acr=urn:monaca:bronze and amr=[pwd]",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "acr-bronze");
      const client = await createClient(ctx, adminToken, "acr-cli-bronze", { kind: "public" });
      try {
        const tokens = await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const idClaims = decodeJwtParts(tokens.idToken, ctx).payload;
        const atClaims = decodeJwtParts(tokens.accessToken, ctx).payload;
        ctx.assert.equal(idClaims.acr, "urn:monaca:bronze");
        ctx.assert.equal(atClaims.acr, "urn:monaca:bronze");
        ctx.assert.includesItem(asArray(idClaims.amr, ctx, "id amr"), "pwd");
        ctx.assert.includesItem(asArray(atClaims.amr, ctx, "at amr"), "pwd");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F29-03",
    name: "F29: Password + TOTP MFA sign-in emits acr=urn:monaca:silver and amr=[pwd, otp]",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "acr-silver");
      const client = await createClient(ctx, adminToken, "acr-cli-silver", { kind: "public" });
      try {
        // Enroll TOTP first
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const totpInit = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totpInit.status, 200);
        const secret = String(asRecord(totpInit.json, ctx, "totp init").secret);
        const totpVer = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
          code: totpCode(secret),
        });
        ctx.assert.equal(totpVer.status, 200);

        // Fresh login jar for password + TOTP
        ctx.http.jar.clear();
        const tokens = await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
          totpSecret: secret,
        });
        const idClaims = decodeJwtParts(tokens.idToken, ctx).payload;
        const atClaims = decodeJwtParts(tokens.accessToken, ctx).payload;
        ctx.assert.equal(idClaims.acr, "urn:monaca:silver");
        ctx.assert.equal(atClaims.acr, "urn:monaca:silver");
        const idAmr = asArray(idClaims.amr, ctx, "id amr");
        ctx.assert.includesItem(idAmr, "pwd");
        ctx.assert.includesItem(idAmr, "otp");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F29-04",
    name: "F29: Mid-session step-up request with acr_values=urn:monaca:silver elevates bronze session",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "acr-stepup");
      const client = await createClient(ctx, adminToken, "acr-cli-stepup", { kind: "public" });
      try {
        // Sign in and enroll TOTP (session stays bronze until step-up or MFA verify)
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const totpInit = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totpInit.status, 200);
        const secret = String(asRecord(totpInit.json, ctx, "totp init").secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });

        // Request silver step-up using existing bronze session cookie
        const pkce = generatePkce();
        const state = crypto.randomUUID();
        const stepAuth = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile",
            state,
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            acr_values: "urn:monaca:silver",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(stepAuth.status, 302);
        const iid = extractInteractionId(stepAuth.location, ctx);

        const mfaRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/mfa/verify`, {
          code: totpCode(secret),
          factor: "totp",
        });
        let redirectTo: string | undefined;
        if (mfaRes.status === 200) {
          redirectTo = asRecord(mfaRes.json, ctx, "mfa").redirect_to as string | undefined;
        } else {
          // If interaction asks for sign-in first
          const signIn = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-in`, {
            email: acct.email,
            password: acct.password,
          });
          ctx.assert.equal(signIn.status, 200);
          const m2 = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/mfa/verify`, {
            code: totpCode(secret),
            factor: "totp",
          });
          ctx.assert.equal(m2.status, 200);
          redirectTo = asRecord(m2.json, ctx, "m2").redirect_to as string | undefined;
        }
        ctx.assert.ok(typeof redirectTo === "string", "step-up must yield redirect_to");
        const code = new URL(redirectTo, ctx.baseUrl).searchParams.get("code");
        ctx.assert.ok(code, "step-up must issue authorization code");

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: pkce.verifier,
            client_id: client.clientId,
          },
          { useJar: false },
        );
        ctx.assert.equal(tokRes.status, 200);
        const tokBody = asRecord(tokRes.json, ctx, "tok");
        const idClaims = decodeJwtParts(String(tokBody.id_token), ctx).payload;
        ctx.assert.equal(idClaims.acr, "urn:monaca:silver");
        ctx.assert.includesItem(asArray(idClaims.amr, ctx, "amr"), "otp");
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F29-05",
    name: "F29: Elevated silver session satisfies prompt=none&acr_values=urn:monaca:silver silently",
    featureId: "F29",
    reqId: "R1-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "acr-silent");
      const client = await createClient(ctx, adminToken, "acr-cli-silent", { kind: "public" });
      try {
        await signInSessionCookie(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const totpInit = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        const secret = String(asRecord(totpInit.json, ctx, "totp").secret);
        await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });

        ctx.http.jar.clear();
        await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
          totpSecret: secret,
          acrValues: "urn:monaca:silver",
        });

        const pkce2 = generatePkce();
        const silentRes = await ctx.http.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile",
            state: crypto.randomUUID(),
            code_challenge: pkce2.challenge,
            code_challenge_method: "S256",
            prompt: "none",
            acr_values: "urn:monaca:silver",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(silentRes.status, 302);
        const loc = new URL(silentRes.location!, ctx.baseUrl);
        ctx.assert.ok(loc.searchParams.has("code"), `expected silent code on silver session, got ${silentRes.location}`);
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F30: @monaca/mcp Tool-Level Cedar Guard + Fail-Closed Per-Call Audit (R6-05)
  // =========================================================================
  {
    id: "T1-F30-01",
    name: "F30: Protected Resource Metadata advertises /mcp/demo resource and tool scopes",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }
      const res = await ctx.http.get("/.well-known/oauth-protected-resource/mcp/demo", { useJar: false });
      ctx.assert.equal(res.status, 200);
      const body = asRecord(res.json, ctx, "protected resource metadata");
      ctx.assert.ok(typeof body.resource === "string" && body.resource.endsWith("/mcp/demo"));
      const scopes = asArray(body.scopes_supported, ctx, "scopes_supported");
      ctx.assert.includesItem(scopes, "tools:read");
      ctx.assert.includesItem(scopes, "tools:write");
    },
  },
  {
    id: "T1-F30-02",
    name: "F30: Delegated agent token with tools:read invokes list_notes on /mcp/demo",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "mcp-call");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "mcp-agt-call");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const mcpRes = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            {
              useJar: false,
              headers: {
                authorization: `Bearer ${String(tok.access_token)}`,
                accept: "application/json, text/event-stream",
              },
            },
          );
          ctx.assert.equal(mcpRes.status, 200, `MCP list_notes failed: ${mcpRes.text}`);
          ctx.assert.includes(mcpRes.text, "note_");
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F30-03",
    name: "F30: Allowed /mcp/demo tool call writes tool.invoked audit with actor_chain and grant_id",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "mcp-audit");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "mcp-agt-audit");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const jti = decodeJwtParts(String(tok.access_token), ctx).payload.jti;
          const mcpRes = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            {
              useJar: false,
              headers: {
                authorization: `Bearer ${String(tok.access_token)}`,
                accept: "application/json, text/event-stream",
              },
            },
          );
          ctx.assert.equal(mcpRes.status, 200);

          const auditRes = await ctx.http.bearerGet(
            `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grant.grantId)}&action=tool.invoked`,
            adminToken,
            { useJar: false },
          );
          ctx.assert.equal(auditRes.status, 200);
          const items = asArray(asRecord(auditRes.json, ctx, "audit").items, ctx, "items");
          const hit = items.find((e) => (e as Record<string, unknown>).jti === jti) as Record<string, unknown> | undefined;
          ctx.assert.ok(hit, "expected tool.invoked audit record for jti");
          ctx.assert.equal(hit.decision, "allow");
          const chain = asArray(hit.actor_chain, ctx, "actor_chain");
          ctx.assert.ok(chain.length >= 2, "actor_chain must contain account and agent");
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F30-04",
    name: "F30: /mcp/demo tools/list and permitted Cedar-guarded tools/call succeed per call",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "mcp-multi");
      try {
        await addOrgMember(ctx, adminToken, ctx.org, acct.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "mcp-agt-multi");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, acct.id, ["tools:read"], resource);
        try {
          const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
            scope: "tools:read",
            resource,
          });
          const hdrs = {
            authorization: `Bearer ${String(tok.access_token)}`,
            accept: "application/json, text/event-stream",
          };
          const listTools = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 10, method: "tools/list", params: {} },
            { useJar: false, headers: hdrs },
          );
          ctx.assert.equal(listTools.status, 200, `tools/list status: ${listTools.text}`);
          ctx.assert.includes(listTools.text, "list_notes");

          const callRes = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            { useJar: false, headers: hdrs },
          );
          ctx.assert.equal(callRes.status, 200, `tools/call status: ${callRes.text}`);
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F30-05",
    name: "F30: In-process @monaca/mcp resourceGuard + Authorizer evaluates Cedar context with act delegation and audits tool.invoked",
    featureId: "F30",
    reqId: "R6-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        [
          `permit(principal == Agent::"agt_mcp_1", action == Action::"list_notes", resource) when { context.delegated == true };`,
          `forbid(principal, action == Action::"delete_note", resource);`,
        ].join("\n"),
      );
      auth.setEntities!(
        JSON.stringify([{ uid: { type: "Agent", id: "agt_mcp_1" }, attrs: {}, parents: [] }]),
      );

      const mcp = (await import("@monaca/mcp")) as {
        MCP_GUARD_KEY: string;
        resourceGuard: (opts: ResourceGuardOptions) => (c: unknown, next: () => Promise<void>) => Promise<Response | void>;
      };
      const recorded: ToolAuditRecord[] = [];

      const verifiedToken: McpVerifiedToken = {
        iss: `${ctx.baseUrl}/t/${ctx.tenant}`,
        sub: "acc_user_1",
        aud: `${ctx.baseUrl}/mcp/demo`,
        tid: "ten_1",
        org: "org_1",
        scope: ["tools:read", "tools:write"],
        act: { sub: "agt_mcp_1" },
        grantId: "grt_1",
        jti: crypto.randomUUID(),
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      };

      const guardOpts = {
        verifier: { verifyAccessToken: () => verifiedToken },
        scopeMap: { list_notes: ["tools:read"], delete_note: ["tools:write"] },
        resourceMetadataUrl: `${ctx.baseUrl}/.well-known/oauth-protected-resource/mcp/demo`,
        expect: { issuer: verifiedToken.iss, audience: verifiedToken.aud },
        auditSink: {
          record: async (entry: ToolAuditRecord) => {
            recorded.push(entry);
          },
        },
        authorizer: auth,
      } as unknown as ResourceGuardOptions;

      const middleware = mcp.resourceGuard(guardOpts);

      const makeFakeContext = (rpcBody: Record<string, unknown>, stored: Map<string, unknown>) => ({
        req: {
          header: (name: string) => (name.toLowerCase() === "authorization" ? "Bearer synthetic.jwt.token" : undefined),
          path: "/mcp/demo",
          raw: new Request("http://127.0.0.1/mcp/demo", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(rpcBody),
          }),
        },
        set: (k: string, v: unknown) => {
          stored.set(k, v);
        },
      });

      // Companion forbid probe ensures resourceGuard actually evaluates options.authorizer
      // (prevents false-pass if @monaca/core Authorizer lands before @monaca/mcp wires authorizer).
      let denyProbeNextCalled = false;
      const denyProbeRes = await middleware(
        makeFakeContext({ jsonrpc: "2.0", id: 0, method: "tools/call", params: { name: "delete_note", arguments: {} } }, new Map()),
        async () => {
          denyProbeNextCalled = true;
        },
      );
      if (denyProbeNextCalled) {
        ctx.skip("@monaca/mcp resourceGuard does not yet integrate Cedar authorizer option");
      }
      ctx.assert.ok(
        denyProbeRes instanceof Response && denyProbeRes.status === 403,
        "companion Cedar forbid probe must reject with 403",
      );
      ctx.assert.ok(
        recorded.some((a) => a.action === "tool.denied" && a.decision === "deny" && a.tool === "delete_note"),
        "companion Cedar forbid probe must record tool.denied audit",
      );

      recorded.length = 0;
      let nextCalled = false;
      const stored = new Map<string, unknown>();
      const res = await middleware(
        makeFakeContext({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } }, stored),
        async () => {
          nextCalled = true;
        },
      );
      ctx.assert.ok(!res || res.status < 400, "permitted Cedar + scope MCP guard call must succeed");
      ctx.assert.equal(nextCalled, true, "next() handler must execute");
      ctx.assert.equal(recorded.length, 1, "exactly one audit record expected");
      ctx.assert.equal(recorded[0]?.action, "tool.invoked");
      ctx.assert.equal(recorded[0]?.decision, "allow");
      ctx.assert.equal(recorded[0]?.token.act?.sub, "agt_mcp_1");
      ctx.assert.ok(stored.has(mcp.MCP_GUARD_KEY), "guard must attach verified context");
    },
  },

  // =========================================================================
  // F31: Webhooks Persistent Queue, X-Monaca-Delivery-Id, DLQ & Replay (R8-04)
  // =========================================================================
  {
    id: "T1-F31-01",
    name: "F31: Webhook delivery includes X-Monaca-Delivery-Id and valid HMAC X-Monaca-Signature",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201, `create webhook status: ${whRes.text}`);
      const whBody = asRecord(whRes.json, ctx, "webhook");
      const whId = String(whBody.id);
      const secret = String(whBody.secret);

      let roleId: string | undefined;
      try {
        await receivers.setScenario({
          webhook: { signingSecret: secret, requireDeliveryId: true, failNextN: 0 },
        });
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("wh-role"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.verified === true) ?? null;
        });
        ctx.assert.equal(hit.meta?.signatureValid, true);
        const deliveryId = hit.headers["x-monaca-delivery-id"];
        ctx.assert.ok(typeof deliveryId === "string" && deliveryId.length > 0, "X-Monaca-Delivery-Id header missing");
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${whId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F31-02",
    name: "F31: Transient webhook receiver 500 failure auto-retries with identical X-Monaca-Delivery-Id",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201);
      const whBody = asRecord(whRes.json, ctx, "webhook");
      const whId = String(whBody.id);
      const secret = String(whBody.secret);

      let roleId: string | undefined;
      try {
        await receivers.setScenario({
          webhook: { signingSecret: secret, requireDeliveryId: true, failNextN: 1, failStatus: 500 },
        });
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("wh-retry"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        const hits = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          const succeeded = items.find((i) => i.meta?.simulatedFailure !== true && i.verified === true);
          return succeeded && items.length >= 2 ? items : null;
        }, 6000, 150);

        const failedHit = hits.find((i) => i.meta?.simulatedFailure === true);
        const okHit = hits.find((i) => i.meta?.simulatedFailure !== true && i.verified === true);
        ctx.assert.ok(failedHit && okHit, "expected both failed and retried delivery attempts");
        ctx.assert.equal(
          okHit.headers["x-monaca-delivery-id"],
          failedHit.headers["x-monaca-delivery-id"],
          "retry must preserve X-Monaca-Delivery-Id",
        );
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${whId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F31-03",
    name: "F31: Persistent failure moves delivery to DLQ and replay delivers with same X-Monaca-Delivery-Id",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201);
      const whBody = asRecord(whRes.json, ctx, "webhook");
      const whId = String(whBody.id);
      const secret = String(whBody.secret);

      let roleId: string | undefined;
      try {
        await receivers.setScenario({
          webhook: { signingSecret: secret, requireDeliveryId: true, failNextN: 10, failStatus: 500 },
        });
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("wh-dlq"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        const dlqDelivery = await pollUntil(async () => {
          const res = await ctx.http.bearerGet(`/v1/webhooks/${whId}/deliveries`, adminToken, { useJar: false });
          if (res.status !== 200) return null;
          const items = (res.json as { items?: Record<string, unknown>[] })?.items ?? [];
          return (
            items.find((d) => d.status === "dlq" || d.status === "dead_letter" || d.status === "failed") ?? null
          );
        }, 8000, 200);
        const deliveryId = String(dlqDelivery.id);

        const failedReqs = await receivers.requests({ provider: "webhook", action: "role.created" });
        const origHeaderId = failedReqs[0]?.headers["x-monaca-delivery-id"];
        ctx.assert.ok(origHeaderId, "failed delivery must have sent X-Monaca-Delivery-Id");

        // Recover receiver and replay from DLQ
        await receivers.setScenario({ webhook: { failNextN: 0 } });
        const replayRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/${deliveryId}/replay`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(replayRes.status === 200 || replayRes.status === 202, `replay status: ${replayRes.text}`);

        const replayedHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.simulatedFailure !== true && i.verified === true) ?? null;
        }, 6000, 150);
        ctx.assert.equal(
          replayedHit.headers["x-monaca-delivery-id"],
          origHeaderId,
          "replayed DLQ delivery must keep the exact same X-Monaca-Delivery-Id",
        );
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${whId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F31-04",
    name: "F31: Manual replay preserves idempotency key so receiver detects deduplicated delivery",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201);
      const whBody = asRecord(whRes.json, ctx, "webhook");
      const whId = String(whBody.id);
      const secret = String(whBody.secret);

      let roleId: string | undefined;
      try {
        await receivers.setScenario({
          webhook: { signingSecret: secret, requireDeliveryId: true, failNextN: 0 },
        });
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("wh-dedup"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.verified === true) ?? null;
        });

        const listRes = await ctx.http.bearerGet(`/v1/webhooks/${whId}/deliveries`, adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200);
        const delivery = asArray(asRecord(listRes.json, ctx, "deliveries").items, ctx, "items")[0] as
          | Record<string, unknown>
          | undefined;
        ctx.assert.ok(delivery && typeof delivery.id === "string", "expected recorded delivery");

        const replayRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/${delivery.id}/replay`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(replayRes.status === 200 || replayRes.status === 202);

        const dedupHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.deduplicated === true) ?? null;
        }, 6000, 150);
        ctx.assert.equal(dedupHit.meta?.deduplicated, true);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${whId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },
  {
    id: "T1-F31-05",
    name: "F31: Rotating webhook signing secret signs queued deliveries with the new secret",
    featureId: "F31",
    reqId: "R8-04",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const whRes = await ctx.http.postJson(
        "/v1/webhooks",
        { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(whRes.status, 201);
      const whId = String(asRecord(whRes.json, ctx, "webhook").id);

      let roleId: string | undefined;
      try {
        const rotRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/secret`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rotRes.status, 200);
        const newSecret = String(asRecord(rotRes.json, ctx, "rotate").secret);

        await receivers.setScenario({
          webhook: { signingSecret: newSecret, requireDeliveryId: true, failNextN: 0 },
        });

        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("wh-rot"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.verified === true) ?? null;
        });
        ctx.assert.equal(hit.meta?.signatureValid, true);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${whId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // =========================================================================
  // F32: Sync Hooks (pre-sign-in, post-sign-in, pre-sign-up, pre-token, R8-03)
  // =========================================================================
  {
    id: "T1-F32-01",
    name: "F32: pre-sign-in sync hook executes before password sign-in and allows flow",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "hook-presi");
      const client = await createClient(ctx, adminToken, "hook-cli-presi", { kind: "public" });
      let hookId: string | undefined;
      try {
        await receivers.setScenario({
          hooks: { rules: [{ hookPoint: "pre-sign-in", email: acct.email, action: "allow" }], defaultAction: "allow" },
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
        hookId = String(assertHookRuleReceived(hookRes, ctx, "create pre-sign-in hook").id);

        const listHooksRes = await ctx.http.bearerGet("/v1/hooks", adminToken, { useJar: false });
        ctx.assert.equal(listHooksRes.status, 200, `GET /v1/hooks status: ${listHooksRes.text}`);
        const hookItems = asArray(asRecord(listHooksRes.json, ctx, "hooks list").items, ctx, "hooks items");
        ctx.assert.ok(
          hookItems.some((h) => (h as Record<string, unknown>).id === hookId),
          "GET /v1/hooks must list created pre-sign-in hook",
        );

        const tokens = await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        ctx.assert.ok(tokens.accessToken.length > 0);
        const hookHits = await receivers.requests({ provider: "hooks", action: "pre-sign-in" });
        ctx.assert.ok(hookHits.length >= 1, "expected pre-sign-in hook invocation on receivers mock");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F32-02",
    name: "F32: post-sign-in sync hook fires after successful sign-in",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "hook-postsi");
      const client = await createClient(ctx, adminToken, "hook-cli-postsi", { kind: "public" });
      let hookId: string | undefined;
      try {
        await receivers.setScenario({
          hooks: { rules: [{ hookPoint: "post-sign-in", action: "allow" }], defaultAction: "allow" },
        });
        const hookRes = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "post-sign-in",
            url: `${receivers.baseUrl}/hooks/post-sign-in`,
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_open",
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        hookId = String(assertHookRuleReceived(hookRes, ctx, "create post-sign-in hook").id);

        await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "hooks", action: "post-sign-in" });
          return items[0] ?? null;
        });
        ctx.assert.equal(hit.meta?.action, "post-sign-in");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F32-03",
    name: "F32: pre-sign-up sync hook fires during sign-up and allows account creation",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, "hook-cli-signup", { kind: "public" });
      let hookId: string | undefined;
      let createdAccountId: string | undefined;
      const signupEmail = ctx.fixtures.email("hook-signup");

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "sign-in-experience for pre-sign-up",
            get: async () => {
              const res = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(res.status, 200);
              return asRecord(res.json, ctx, "sie snapshot");
            },
            restore: async (snap) => {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  sign_up_enabled: snap.sign_up_enabled,
                  sign_up_email_verification_required: snap.sign_up_email_verification_required,
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            await ctx.http.patchJson(
              "/v1/sign-in-experience",
              { sign_up_enabled: true, sign_up_email_verification_required: false },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            await receivers.setScenario({
              hooks: { rules: [{ hookPoint: "pre-sign-up", action: "allow" }], defaultAction: "allow" },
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
            hookId = String(assertHookRuleReceived(hookRes, ctx, "create pre-sign-up hook").id);

            const pkce = generatePkce();
            const authRes = await ctx.http.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid profile email",
                state: crypto.randomUUID(),
                code_challenge: pkce.challenge,
                code_challenge_method: "S256",
                organization: ctx.org,
              }).toString()}`,
            );
            ctx.assert.equal(authRes.status, 302);
            const iid = extractInteractionId(authRes.location, ctx);

            const suRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${iid}/sign-up`, {
              email: signupEmail,
              password: `P@ss-${crypto.randomUUID()}`,
              display_name: "Hook Signup User",
            });
            ctx.assert.equal(suRes.status, 200, `sign-up failed: ${suRes.text}`);
            const hookHits = await receivers.requests({ provider: "hooks", action: "pre-sign-up" });
            ctx.assert.ok(hookHits.length >= 1, "expected pre-sign-up hook call");

            const findAcct = await ctx.http.bearerGet(
              `/v1/accounts?query=${encodeURIComponent(signupEmail)}`,
              adminToken,
              { useJar: false },
            );
            const items = (findAcct.json as { items?: Record<string, unknown>[] })?.items ?? [];
            if (items[0] && typeof items[0].id === "string") {
              createdAccountId = items[0].id;
            }
          },
        );
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (createdAccountId) {
          await ctx.http.delete(`/v1/accounts/${createdAccountId}?confirm=${encodeURIComponent(signupEmail)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
      }
    },
  },
  {
    id: "T1-F32-04",
    name: "F32: pre-token sync hook enrich_claims injects custom claims into issued tokens",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "hook-enrich");
      const client = await createClient(ctx, adminToken, "hook-cli-enrich", { kind: "public" });
      let hookId: string | undefined;
      try {
        await receivers.setScenario({
          hooks: {
            rules: [
              {
                hookPoint: "pre-token",
                action: "enrich_claims",
                claims: { department: "platform", tier: "gold" },
                idTokenClaims: { department: "platform" },
                accessTokenClaims: { tier: "gold" },
              },
            ],
            defaultAction: "allow",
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
        hookId = String(assertHookRuleReceived(hookRes, ctx, "create pre-token hook").id);

        const tokens = await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const idClaims = decodeJwtParts(tokens.idToken, ctx).payload;
        const atClaims = decodeJwtParts(tokens.accessToken, ctx).payload;
        ctx.assert.equal(idClaims.department, "platform", "id_token must carry enriched claim");
        ctx.assert.equal(atClaims.tier, "gold", "access_token must carry enriched claim");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await acct.remove();
      }
    },
  },
  {
    id: "T1-F32-05",
    name: "F32: Authenticated sync hook signs outbound request and DELETE /v1/hooks/{hook} removes it",
    featureId: "F32",
    reqId: "R8-03",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "hook-sig");
      const client = await createClient(ctx, adminToken, "hook-cli-sig", { kind: "public" });
      let hookId: string | undefined;
      try {
        // Start from no secret and no rules: this case owns the signing assertion, and a scenario
        // left behind by an earlier case would make an unsigned hook fail with a 401 that looks
        // like a server bug.
        await receivers.setScenario({ hooks: { hookSecret: null, rules: [], defaultAction: "allow" } });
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
        const hookBody = assertHookRuleReceived(hookRes, ctx, "create signed hook");
        hookId = String(hookBody.id);
        const secret = typeof hookBody.secret === "string" ? hookBody.secret : undefined;
        if (secret) {
          await receivers.setScenario({
            hooks: { hookSecret: secret, secretHookPoint: "pre-sign-in", rules: [{ hookPoint: "pre-sign-in", action: "allow" }], defaultAction: "allow" },
          });
        }

        await performAuthCodeFlow(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const hits = await receivers.requests({ provider: "hooks", action: "pre-sign-in" });
        ctx.assert.ok(hits.length >= 1);
        ctx.assert.equal(hits[0]?.verified, true, "hook signature/bearer verification must pass");

        const delRes = await ctx.http.delete(`/v1/hooks/${hookId}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.equal(delRes.status, 204, `delete hook ${hookId}: ${delRes.text}`);
        const deletedId = hookId;
        hookId = undefined;

        const listAfterRes = await ctx.http.bearerGet("/v1/hooks", adminToken, { useJar: false });
        ctx.assert.equal(listAfterRes.status, 200, `GET /v1/hooks after delete status: ${listAfterRes.text}`);
        const afterItems = asArray(asRecord(listAfterRes.json, ctx, "hooks list after delete").items, ctx, "items");
        ctx.assert.ok(
          !afterItems.some((h) => (h as Record<string, unknown>).id === deletedId),
          "deleted hook must no longer appear in GET /v1/hooks",
        );
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await acct.remove();
      }
    },
  },

  // =========================================================================
  // F33: Hosted Login zh-CN i18n & Per-Tenant Branding / custom_css (R8-05/06)
  // =========================================================================
  {
    id: "T1-F33-01",
    name: "F33: GET /t/{tenant}/sign-in-copy?lang=zh-CN returns built-in Chinese dictionary without key leaks",
    featureId: "F33",
    reqId: "R8-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const res = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=zh-CN`, { useJar: false });
      ctx.assert.equal(res.status, 200, `sign-in-copy zh-CN status: ${res.text}`);
      const body = asRecord(res.json, ctx, "sign-in-copy");
      const lang = body.language;
      ctx.assert.ok(typeof lang === "string" && lang.toLowerCase() === "zh-cn", `expected zh-cn, got ${String(lang)}`);
      const phrases = asRecord(body.phrases, ctx, "phrases");
      const values = Object.values(phrases);
      ctx.assert.ok(values.length > 0, "zh-CN phrases dictionary must be populated");
      for (const [k, v] of Object.entries(phrases)) {
        ctx.assert.ok(typeof v === "string" && v.length > 0 && v !== k, `phrase ${k} must not leak raw key`);
      }
    },
  },
  {
    id: "T1-F33-02",
    name: "F33: Accept-Language zh-Hans-CN and ?lang=zh negotiate cleanly to Chinese copy",
    featureId: "F33",
    reqId: "R8-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const headerRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy`, {
        useJar: false,
        headers: { "accept-language": "zh-Hans-CN, zh;q=0.9, en;q=0.5" },
      });
      ctx.assert.equal(headerRes.status, 200);
      const hLang = String(asRecord(headerRes.json, ctx, "header copy").language).toLowerCase();
      ctx.assert.ok(hLang === "zh-cn" || hLang === "zh", `expected zh/zh-cn negotiation, got ${hLang}`);

      const qRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=zh`, { useJar: false });
      ctx.assert.equal(qRes.status, 200);
      const qBody = asRecord(qRes.json, ctx, "zh fallback copy");
      const qLang = String(qBody.language).toLowerCase();
      ctx.assert.ok(qLang === "zh-cn" || qLang === "zh", `expected zh/zh-cn fallback, got ${qLang}`);
      ctx.assert.ok(Object.keys(asRecord(qBody.phrases, ctx, "phrases")).length > 0, "phrases must be non-empty");
    },
  },
  {
    id: "T1-F33-03",
    name: "F33: Per-tenant branding and safe custom_css update via sign-in-experience with snapshot restore",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ctx.fixtures.withSnapshot(
        {
          label: "tenant branding",
          get: async () => {
            const res = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
            ctx.assert.equal(res.status, 200);
            return asRecord(res.json, ctx, "sie snapshot");
          },
          restore: async (snap) => {
            const origBranding = snap.branding as Record<string, unknown> | undefined;
            if (origBranding) {
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  branding: {
                    display_name: origBranding.display_name ?? "",
                    primary_color: origBranding.primary_color ?? "",
                    logo_url: origBranding.logo_url ?? "",
                    custom_css: origBranding.custom_css ?? "",
                  },
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            }
          },
        },
        async () => {
          const patchRes = await ctx.http.patchJson(
            "/v1/sign-in-experience",
            {
              branding: {
                display_name: "Monaca Branded Portal",
                primary_color: "#2563EB",
                logo_url: "https://example.com/logo.png",
                custom_css: ".auth-card { border-radius: 12px; }",
              },
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(patchRes.status, 200, `branding patch status: ${patchRes.text}`);

          const pubRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
          ctx.assert.equal(pubRes.status, 200);
          const branding = asRecord(asRecord(pubRes.json, ctx, "pub sie").branding, ctx, "branding");
          ctx.assert.equal(branding.display_name, "Monaca Branded Portal");
          ctx.assert.equal(branding.primary_color, "#2563EB");
          ctx.assert.equal(branding.logo_url, "https://example.com/logo.png");
          ctx.assert.equal(branding.custom_css, ".auth-card { border-radius: 12px; }");
        },
      );
    },
  },
  {
    id: "T1-F33-04",
    name: "F33: Per-client safe custom_css overrides tenant branding CSS on ?client_id=",
    featureId: "F33",
    reqId: "R8-05",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const clientCss = ".client-override { color: #111827; }";
      const client = await createClient(ctx, adminToken, "brand-css", {
        kind: "public",
        customCss: clientCss,
      });
      try {
        const res = await ctx.http.get(
          `/t/${ctx.tenant}/sign-in-experience?client_id=${encodeURIComponent(client.clientId)}`,
          { useJar: false },
        );
        ctx.assert.equal(res.status, 200);
        const branding = asRecord(asRecord(res.json, ctx, "pub sie").branding, ctx, "branding");
        ctx.assert.equal(branding.custom_css, clientCss);
      } finally {
        await client.remove();
      }
    },
  },
  {
    id: "T1-F33-05",
    name: "F33: PATCH /v1/sign-in-copy configures zh-CN default language and custom phrase overrides",
    featureId: "F33",
    reqId: "R8-06",
    milestone: "M3",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ctx.fixtures.withSnapshot(
        {
          label: "sign-in-copy",
          get: async () => {
            const res = await ctx.http.bearerGet("/v1/sign-in-copy", adminToken, { useJar: false });
            ctx.assert.equal(res.status, 200);
            return asRecord(res.json, ctx, "copy snapshot");
          },
          restore: async (snap) => {
            const langs = (snap.languages as Array<{ language: string; phrases: Record<string, string> }>) ?? [];
            const zhPrev = langs.find((l) => l.language === "zh-cn")?.phrases ?? {};
            await ctx.http.patchJson(
              "/v1/sign-in-copy",
              {
                default_language: snap.default_language ?? "en",
                language: "zh-CN",
                phrases: Object.keys(zhPrev).length > 0 ? zhPrev : { "signIn.title": "" },
              },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
          },
        },
        async () => {
          const patchRes = await ctx.http.patchJson(
            "/v1/sign-in-copy",
            {
              default_language: "zh-CN",
              language: "zh-CN",
              phrases: { "signIn.title": "欢迎登录统一认证中心" },
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(patchRes.status, 200, `patch sign-in-copy status: ${patchRes.text}`);

          const pubRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy`, { useJar: false });
          ctx.assert.equal(pubRes.status, 200);
          const pubBody = asRecord(pubRes.json, ctx, "pub copy");
          ctx.assert.equal(String(pubBody.default_language).toLowerCase(), "zh-cn");
          ctx.assert.equal(String(pubBody.language).toLowerCase(), "zh-cn");
          const phrases = asRecord(pubBody.phrases, ctx, "phrases");
          ctx.assert.equal(phrases["signIn.title"], "欢迎登录统一认证中心");
        },
      );
    },
  },
];
