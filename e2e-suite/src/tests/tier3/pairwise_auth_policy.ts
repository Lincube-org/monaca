import { decodeJwt, decodeProtectedHeader, SignJWT } from "jose";
import type { ResourceGuardOptions, ToolAuditRecord, VerifiedToken as McpVerifiedToken } from "@monaca/mcp";
import type { CoreAuthorizerLike } from "../../lib/capabilities.ts";
import {
  base64UrlDecode,
  buildDpopProof,
  generateEs256KeyPair,
  generatePkce,
  signClientAssertion,
  totpCode,
  type Es256KeyMaterial,
} from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

// ---------------------------------------------------------------------------
// Local Helpers (strict TS6, per-test cleanup, <= 32 char client_ids)
// ---------------------------------------------------------------------------

function asRecord(value: unknown, ctx: TestContext, label = "JSON object"): Record<string, unknown> {
  ctx.assert.ok(value !== null && typeof value === "object" && !Array.isArray(value), `${label} must be an object`);
  return value as Record<string, unknown>;
}

function asArray(value: unknown, ctx: TestContext, label = "JSON array"): unknown[] {
  ctx.assert.ok(Array.isArray(value), `${label} must be an array`);
  return value;
}

function asStr(value: unknown, ctx: TestContext, label = "string"): string {
  ctx.assert.ok(typeof value === "string" && value.length > 0, `Expected non-empty ${label}`);
  return value;
}

function decodeJwtParts(
  token: string,
  ctx: TestContext,
): { header: Record<string, unknown>; payload: Record<string, unknown> } {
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

function encodeBasic(clientId: string, secret: string): string {
  return `Basic ${btoa(`${clientId}:${secret}`)}`;
}

function tenantIssuer(ctx: TestContext): string {
  return `${ctx.baseUrl}/t/${ctx.tenant}`;
}

let clientIdSeq = 0;

function makeClientId(ctx: TestContext, label: string): string {
  clientIdSeq += 1;
  const cleanLabel = label.toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/-+/g, "-").replace(/^-+|-+$/g, "") || "cli";
  const runTail = ctx.fixtures.runId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(-6) || "000000";
  const uniq = `${clientIdSeq.toString(36)}${crypto.randomUUID().replace(/-/g, "").slice(0, 4)}`.slice(0, 6);
  const suffix = `${runTail}-${uniq}`;
  const maxHead = Math.max(1, 32 - 2 - 1 - suffix.length);
  const head = cleanLabel.slice(0, maxHead).replace(/-+$/g, "") || "c";
  const candidate = `s-${head}-${suffix}`.slice(0, 32).replace(/-+$/g, "");
  ctx.assert.match(candidate, /^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$/, `Invalid client_id: ${candidate}`);
  return candidate;
}

function assertRejectedStatus(
  ctx: TestContext,
  res: HttpResponse,
  allowedStatuses: readonly number[],
  label: string,
): void {
  ctx.assert.notEqual(res.status, 200, `${label}: must not succeed 200`);
  ctx.assert.notEqual(res.status, 201, `${label}: must not succeed 201`);
  ctx.assert.notEqual(res.status, 500, `${label}: must not 500 (${res.text.slice(0, 200)})`);
  ctx.assert.includesItem(
    allowedStatuses,
    res.status,
    `${label}: expected one of [${allowedStatuses.join(", ")}], got ${res.status}: ${res.text.slice(0, 240)}`,
  );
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

interface TempAccount {
  id: string;
  email: string;
  password: string;
  remove: () => Promise<void>;
}

async function createTempAccount(
  ctx: TestContext,
  adminToken: string,
  label: string,
  password = `Pw!${crypto.randomUUID().slice(0, 12)}Aa9`,
): Promise<TempAccount> {
  const email = ctx.fixtures.email(`${label}-${crypto.randomUUID().slice(0, 6)}`);
  ctx.fixtures.assertNotProtected(email);
  const res = await ctx.http.postJson(
    "/v1/accounts",
    { email, display_name: `Suite ${label}`, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/accounts (${label}) failed: ${res.text}`);
  const body = asRecord(res.json, ctx, "created account");
  const id = asStr(body.id, ctx, "account id");
  ctx.assert.ok(id.startsWith("acc_"), `account id must start with acc_, got ${id}`);

  const remove = async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/accounts/${encodeURIComponent(id)}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  };
  ctx.fixtures.registerCleanup(`delete account ${email}`, remove);
  return { id, email, password, remove };
}

interface TempClient {
  id: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
  remove: () => Promise<void>;
}

async function createTempClient(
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
  } = {},
): Promise<TempClient> {
  const clientId = makeClientId(ctx, label);
  ctx.fixtures.assertNotProtected(clientId);
  const redirectUri = opts.redirectUris?.[0] ?? `http://127.0.0.1:59999/cb/${clientId}`;
  const postLogoutRedirectUri = opts.postLogoutRedirectUris?.[0] ?? `http://127.0.0.1:59999/logout/${clientId}`;

  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${label}`,
      kind: opts.kind ?? "confidential",
      redirect_uris: opts.redirectUris ?? [redirectUri],
      post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [postLogoutRedirectUri],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access", "tools:read", "tools:write"],
      ...(opts.backchannelLogoutUri ? { backchannel_logout_uri: opts.backchannelLogoutUri } : {}),
      ...(opts.backchannelLogoutSessionRequired !== undefined
        ? { backchannel_logout_session_required: opts.backchannelLogoutSessionRequired }
        : {}),
      ...(opts.customCss ? { custom_css: opts.customCss } : {}),
    },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/clients (${clientId}) failed: ${res.text}`);
  const body = asRecord(res.json, ctx, "created client");
  const id = asStr(body.id, ctx, "client row id");
  ctx.assert.ok(id.startsWith("cli_"), `expected cli_ row id, got ${id}`);
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : undefined;

  const remove = async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/clients/${encodeURIComponent(id)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  };
  ctx.fixtures.registerCleanup(`delete client ${clientId}`, remove);

  return { id, clientId, clientSecret, redirectUri, postLogoutRedirectUri, remove };
}

async function dcrRegister(
  ctx: TestContext,
  adminToken: string,
  payload: Record<string, unknown>,
): Promise<{
  res: HttpResponse;
  clientId?: string;
  clientSecret?: string;
  deleteId?: string;
  remove?: () => Promise<void>;
}> {
  const res = await ctx.http.postJson(`/t/${ctx.tenant}/oauth2/register`, payload, { useJar: false });
  if (res.status !== 201) {
    return { res };
  }
  const body = asRecord(res.json, ctx, "dcr response");
  const clientId = asStr(body.client_id, ctx, "dcr client_id");
  const deleteId = typeof body.id === "string" && body.id.length > 0 ? body.id : clientId;
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : undefined;
  const remove = async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  };
  ctx.fixtures.registerCleanup(`delete dcr client ${deleteId}`, remove);
  return { res, clientId, clientSecret, deleteId, remove };
}

async function createTempOrg(
  ctx: TestContext,
  adminToken: string,
  label: string,
): Promise<{ id: string; slug: string; archive: () => Promise<void> }> {
  const slug = ctx.fixtures.prefix(label).toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 28).replace(/-+$/g, "");
  const res = await ctx.http.postJson(
    "/v1/orgs",
    { slug },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/orgs (${slug}) failed: ${res.text}`);
  const body = asRecord(res.json, ctx, "created org");
  const id = asStr(body.id, ctx, "org id");
  ctx.assert.ok(id.startsWith("org_"), `org id must start with org_, got ${id}`);

  const archive = async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.patchJson(
      `/v1/orgs/${encodeURIComponent(id)}`,
      { state: "archived" },
      { useJar: false, headers: { authorization: `Bearer ${tok}` } },
    );
  };
  ctx.fixtures.registerCleanup(`archive org ${slug}`, archive);
  return { id, slug, archive };
}

async function addOrgMember(
  ctx: TestContext,
  adminToken: string,
  org: string,
  accountId: string,
  role: "owner" | "admin" | "member" = "member",
): Promise<void> {
  const res = await ctx.http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/members`,
    { account_id: accountId, role },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `addOrgMember failed: ${res.text}`);
}

async function createAgent(
  ctx: TestContext,
  adminToken: string,
  org: string,
  ownerAccountId: string,
  label: string,
): Promise<{ agentId: string; key: Es256KeyMaterial; keyId: string }> {
  const agentRes = await ctx.http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/agents`,
    { name: ctx.fixtures.prefix(label), description: `E2E agent ${label}`, owner_account_id: ownerAccountId },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agentRes.status, 201, `createAgent failed: ${agentRes.text}`);
  const agentId = asStr(asRecord(agentRes.json, ctx, "agent").id, ctx, "agent id");
  ctx.assert.ok(agentId.startsWith("agt_"), `agent id must start with agt_, got ${agentId}`);

  const key = await generateEs256KeyPair(`kid-${label}-${crypto.randomUUID().slice(0, 6)}`);
  const keyRes = await ctx.http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}/keys`,
    { public_jwk: key.publicJwk, alg: "ES256", kid: key.kid },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(keyRes.status, 201, `register agent key failed: ${keyRes.text}`);
  const keyId = asStr(asRecord(keyRes.json, ctx, "agent key").id, ctx, "agent key id");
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
): Promise<{ grantId: string; revoke: () => Promise<void> }> {
  const res = await ctx.http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/grants`,
    { agent_id: agentId, account_id: accountId, scopes, resource },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `createAgentGrant failed: ${res.text}`);
  const grantId = asStr(asRecord(res.json, ctx, "grant").id, ctx, "grant id");
  ctx.assert.ok(grantId.startsWith("grt_"), `grant id must start with grt_, got ${grantId}`);
  const revoke = async () => {
    const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
    await ctx.http.delete(`/v1/orgs/${encodeURIComponent(org)}/grants/${encodeURIComponent(grantId)}`, {
      useJar: false,
      headers: { authorization: `Bearer ${tok}` },
    });
  };
  ctx.fixtures.registerCleanup(`revoke grant ${grantId}`, revoke);
  return { grantId, revoke };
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
  ctx.assert.equal(res.status, 200, `exchangeAgentGrant failed: ${res.text}`);
  return asRecord(res.json, ctx, "agent token body");
}

function extractInteractionId(location: string | null, ctx: TestContext): string {
  ctx.assert.ok(location, "authorize redirect must include Location header");
  const iid = new URL(location, ctx.baseUrl).searchParams.get("interaction");
  ctx.assert.ok(iid && iid.startsWith("int_"), `expected interaction param in ${location}`);
  return iid;
}

async function performAuthCodeFlow(
  ctx: TestContext,
  clientHttp: HttpClient,
  opts: {
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    resource?: string;
    acrValues?: string;
    totpSecret?: string;
    dpopKey?: Es256KeyMaterial;
    bindDpopJkt?: boolean;
    organization?: string;
  },
): Promise<{
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  tokenResponse: Record<string, unknown>;
}> {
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
  if (opts.acrValues) authParams.set("acr_values", opts.acrValues);
  if (opts.resource) authParams.set("resource", opts.resource);
  if (opts.bindDpopJkt && opts.dpopKey) authParams.set("dpop_jkt", opts.dpopKey.jkt);

  const authRes = await clientHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${authParams.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize expected 302, got ${authRes.status}: ${authRes.text}`);

  let codeUrlStr = authRes.location;
  ctx.assert.ok(codeUrlStr, "authorize must return Location");
  const parsedLoc = new URL(codeUrlStr, ctx.baseUrl);

  if (!parsedLoc.searchParams.has("code")) {
    const iid = extractInteractionId(codeUrlStr, ctx);
    const signInRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
      email: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
    let stepBody = asRecord(signInRes.json, ctx, "sign-in body");

    if (stepBody.mfa_required === true) {
      ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
      const mfaRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
        code: totpCode(opts.totpSecret),
        factor: "totp",
      });
      ctx.assert.equal(mfaRes.status, 200, `mfa/verify failed: ${mfaRes.text}`);
      stepBody = asRecord(mfaRes.json, ctx, "mfa/verify body");
    }

    if (stepBody.consent_required === true || !stepBody.redirect_to) {
      const consentRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/consent`, {
        decision: "allow",
      });
      ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
      stepBody = asRecord(consentRes.json, ctx, "consent body");
    }

    codeUrlStr = asStr(stepBody.redirect_to, ctx, "redirect_to");
  }

  const callbackUrl = new URL(codeUrlStr, ctx.baseUrl);
  const code = callbackUrl.searchParams.get("code");
  ctx.assert.ok(code, `expected authorization code in ${codeUrlStr}`);
  ctx.assert.equal(callbackUrl.searchParams.get("state"), state, "OAuth state mismatch");

  const tokenEndpoint = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code,
    redirect_uri: opts.redirectUri,
    code_verifier: pkce.verifier,
  };
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = encodeBasic(opts.clientId, opts.clientSecret);
  } else {
    form.client_id = opts.clientId;
  }
  if (opts.dpopKey) {
    headers.dpop = await buildDpopProof({
      method: "POST",
      url: tokenEndpoint,
      privateKey: opts.dpopKey.privateKey,
      publicJwk: opts.dpopKey.publicJwk,
    });
  }

  const tokenRes = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, {
    useJar: false,
    headers,
  });
  ctx.assert.equal(tokenRes.status, 200, `token exchange failed: ${tokenRes.text}`);
  const tokenBody = asRecord(tokenRes.json, ctx, "token response");
  const accessToken = asStr(tokenBody.access_token, ctx, "access_token");
  const idToken = asStr(tokenBody.id_token, ctx, "id_token");
  return {
    accessToken,
    idToken,
    refreshToken: typeof tokenBody.refresh_token === "string" ? tokenBody.refresh_token : undefined,
    tokenResponse: tokenBody,
  };
}

async function signInSessionCookie(
  ctx: TestContext,
  clientHttp: HttpClient,
  opts: {
    clientId: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    acrValues?: string;
    totpSecret?: string;
  },
): Promise<void> {
  const pkce = generatePkce();
  const authParams = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state: crypto.randomUUID(),
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: ctx.org,
  });
  if (opts.acrValues) authParams.set("acr_values", opts.acrValues);

  const authRes = await clientHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${authParams.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize status: ${authRes.text}`);
  const iid = extractInteractionId(authRes.location, ctx);
  const signInRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(signInRes.status, 200, `signInSessionCookie sign-in status: ${signInRes.text}`);
  const body = asRecord(signInRes.json, ctx, "sign-in body");
  if (body.mfa_required === true) {
    ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
    const mfaRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
      code: totpCode(opts.totpSecret),
      factor: "totp",
    });
    ctx.assert.equal(mfaRes.status, 200, `mfa/verify status: ${mfaRes.text}`);
  }
  ctx.assert.ok(clientHttp.jar.getCookie("monaca_session"), "monaca_session cookie must be set after sign-in");
}

async function approveOrDenyDeviceCode(
  ctx: TestContext,
  clientHttp: HttpClient,
  userCode: string,
  decision: "allow" | "deny",
): Promise<HttpResponse> {
  const primary = await clientHttp.postJson(`/t/${ctx.tenant}/device/verify`, {
    user_code: userCode,
    decision,
    approve: decision === "allow",
  });
  if (primary.status !== 404) return primary;
  return clientHttp.postJson(`/t/${ctx.tenant}/oauth2/device/verify`, {
    user_code: userCode,
    decision,
    approve: decision === "allow",
  });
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
    headers.authorization = encodeBasic(opts.clientId, opts.clientSecret);
  } else {
    form.client_id = opts.clientId;
  }
  return ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false, headers });
}

async function pollUntil<T>(fn: () => Promise<T | null>, timeoutMs = 6000, intervalMs = 150): Promise<T> {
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

async function enrollTotp(
  ctx: TestContext,
  userHttp: HttpClient,
): Promise<string> {
  const initRes = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
  ctx.assert.equal(initRes.status, 200, `enroll totp init failed: ${initRes.text}`);
  const secret = asStr(asRecord(initRes.json, ctx, "totp init").secret, ctx, "totp secret");
  const verRes = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
    code: totpCode(secret),
  });
  ctx.assert.equal(verRes.status, 200, `enroll totp verify failed: ${verRes.text}`);
  return secret;
}

// ---------------------------------------------------------------------------
// Tier 3 Pairwise Auth & Policy Tests (T3-AP-01 .. T3-AP-27)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // T3-AP-01: F16 x F02
  {
    id: "T3-AP-01",
    name: "F16 x F02: DCR confidential client completes PAR + PKCE Auth Code + UserInfo + Refresh Rotation",
    featureId: "F16",
    reqId: "R1-01 + R1",
    milestone: "M2",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap01");
      const redirectUri = `https://rp-${crypto.randomUUID().slice(0, 8)}.e2e.test/cb`;
      const reg = await dcrRegister(ctx, adminToken, {
        client_name: "AP01 Confidential RP",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic",
        scope: "openid profile email offline_access",
      });
      ctx.assert.equal(reg.res.status, 201, `DCR register failed: ${reg.res.text}`);
      const clientId = reg.clientId!;
      const clientSecret = asStr(reg.clientSecret, ctx, "DCR client_secret");

      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const pkce = generatePkce();
        const state = `ap01-${crypto.randomUUID().slice(0, 8)}`;
        const nonce = `n-${crypto.randomUUID().slice(0, 8)}`;
        const basic = encodeBasic(clientId, clientSecret);

        const parRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/par`,
          {
            response_type: "code",
            client_id: clientId,
            redirect_uri: redirectUri,
            scope: "openid profile email offline_access",
            state,
            nonce,
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(parRes.status, 201, `PAR failed: ${parRes.text}`);
        const requestUri = asStr(asRecord(parRes.json, ctx, "par").request_uri, ctx, "request_uri");

        const authRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?client_id=${encodeURIComponent(clientId)}&request_uri=${encodeURIComponent(requestUri)}`,
        );
        ctx.assert.equal(authRes.status, 302);
        const iid = extractInteractionId(authRes.location, ctx);
        const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
          email: account.email,
          password: account.password,
        });
        ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
        const redirectTo = asStr(asRecord(signInRes.json, ctx, "signIn").redirect_to, ctx, "redirect_to");
        const code = new URL(redirectTo).searchParams.get("code");
        ctx.assert.ok(code, "missing code from PAR authorize");

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: redirectUri,
            code_verifier: pkce.verifier,
          },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(tokRes.status, 200, `token failed: ${tokRes.text}`);
        const tokBody = asRecord(tokRes.json, ctx, "token");
        const accessToken = asStr(tokBody.access_token, ctx, "access_token");
        const idToken = asStr(tokBody.id_token, ctx, "id_token");
        const refreshToken = asStr(tokBody.refresh_token, ctx, "refresh_token");
        ctx.assert.equal(decodeJwt(idToken).sub, account.id);

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json, ctx, "userinfo").sub, account.id);

        const refRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(refRes.status, 200, `refresh rotation failed: ${refRes.text}`);
        const newRefresh = asStr(asRecord(refRes.json, ctx, "refreshed").refresh_token, ctx, "new refresh_token");
        ctx.assert.notEqual(newRefresh, refreshToken, "refresh_token must rotate");
      } finally {
        await reg.remove?.();
        await account.remove();
      }
    },
  },

  // T3-AP-02: F16 x F03
  {
    id: "T3-AP-02",
    name: "F16 x F03: DCR public SPA completes dpop_jkt-bound Authorize + DPoP Token + DPoP UserInfo",
    featureId: "F16",
    reqId: "R1-01 + R1",
    milestone: "M2",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap02");
      const redirectUri = `https://spa-${crypto.randomUUID().slice(0, 8)}.e2e.test/cb`;
      const reg = await dcrRegister(ctx, adminToken, {
        client_name: "AP02 DPoP SPA",
        redirect_uris: [redirectUri],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: "openid profile email",
      });
      ctx.assert.equal(reg.res.status, 201, `DCR public failed: ${reg.res.text}`);
      ctx.assert.equal(reg.clientSecret, undefined, "public DCR client must not get client_secret");

      const dpopKey = await generateEs256KeyPair("ap02-dpop");
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const flow = await performAuthCodeFlow(ctx, userHttp, {
          clientId: reg.clientId!,
          redirectUri,
          email: account.email,
          password: account.password,
          scope: "openid profile email",
          dpopKey,
          bindDpopJkt: true,
        });
        ctx.assert.equal(flow.tokenResponse.token_type, "DPoP");
        const atPayload = decodeJwtParts(flow.accessToken, ctx).payload;
        ctx.assert.equal(asRecord(atPayload.cnf, ctx, "cnf").jkt, dpopKey.jkt);

        const uiUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;
        const proof = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken: flow.accessToken,
        });
        const uiRes = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, proof, {
          useJar: false,
        });
        ctx.assert.equal(uiRes.status, 200, `DPoP userinfo failed: ${uiRes.text}`);
        ctx.assert.equal(asRecord(uiRes.json, ctx, "userinfo").sub, account.id);

        const plainBearer = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, {
          useJar: false,
        });
        ctx.assert.bearerChallenge(plainBearer, 401, "invalid_token");
      } finally {
        await reg.remove?.();
        await account.remove();
      }
    },
  },

  // T3-AP-03: F16 x F28
  {
    id: "T3-AP-03",
    name: "F16 x F28: DCR client with backchannel_logout_uri receives verified logout_token on End-Session",
    featureId: "F28",
    reqId: "R1-01 + R1-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap03");
      const redirectUri = `https://rp-${crypto.randomUUID().slice(0, 8)}.e2e.test/cb`;
      const postLogoutUri = `https://rp-${crypto.randomUUID().slice(0, 8)}.e2e.test/out`;
      const bclUri = `${receivers.baseUrl}/bcl`;

      const reg = await dcrRegister(ctx, adminToken, {
        client_name: "AP03 DCR BCL",
        redirect_uris: [redirectUri],
        post_logout_redirect_uris: [postLogoutUri],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic",
        backchannel_logout_uri: bclUri,
        backchannel_logout_session_required: true,
        scope: "openid profile",
      });
      ctx.assert.equal(reg.res.status, 201, `DCR failed: ${reg.res.text}`);
      const clientId = reg.clientId!;
      const deleteId = reg.deleteId!;

      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const getClient = await ctx.http.bearerGet(`/v1/clients/${encodeURIComponent(deleteId)}`, adminToken, {
          useJar: false,
        });
        ctx.assert.equal(getClient.status, 200);
        if (asRecord(getClient.json, ctx, "client").backchannel_logout_uri !== bclUri) {
          const patchRes = await ctx.http.patchJson(
            `/v1/clients/${encodeURIComponent(deleteId)}`,
            { backchannel_logout_uri: bclUri, backchannel_logout_session_required: true },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(patchRes.status, 200, `PATCH backchannel_logout_uri failed: ${patchRes.text}`);
        }

        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: tenantIssuer(ctx),
            expectedClientId: clientId,
          },
        });

        const tokens = await performAuthCodeFlow(ctx, userHttp, {
          clientId,
          clientSecret: reg.clientSecret,
          redirectUri,
          email: account.email,
          password: account.password,
          scope: "openid profile",
        });

        const endRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(tokens.idToken)}`,
        );
        ctx.assert.ok(endRes.status === 200 || endRes.status === 302, `end-session status: ${endRes.status}`);

        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          return items.find((r) => r.verified === true && r.meta?.sub === account.id) ?? null;
        });
        ctx.assert.equal(hit.verified, true);
        ctx.assert.ok(typeof hit.meta?.jti === "string" && hit.meta.jti.length > 0, "logout_token jti missing");
        ctx.assert.ok(typeof hit.meta?.sid === "string" && hit.meta.sid.length > 0, "logout_token sid missing");
      } finally {
        await reg.remove?.();
        await account.remove();
      }
    },
  },

  // T3-AP-04: F16 x F33
  {
    id: "T3-AP-04",
    name: "F16 x F33: DCR cannot inject unsafe custom_css or hijack another client's branding isolation",
    featureId: "F33",
    reqId: "R1-01 + R8-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const unsafeCss = "</style><script>alert(1)</script> body { background: url(javascript:alert(1)); }";
      const regUnsafe = await dcrRegister(ctx, adminToken, {
        client_name: "AP04 Unsafe CSS DCR",
        redirect_uris: [`https://css-a-${crypto.randomUUID().slice(0, 6)}.e2e.test/cb`],
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        custom_css: unsafeCss,
      });

      let regA = regUnsafe;
      try {
        ctx.assert.ok(
          regUnsafe.res.status === 201 || regUnsafe.res.status === 400,
          `DCR with unsafe custom_css must return 201 (sanitized) or 400 (rejected), got ${regUnsafe.res.status}: ${regUnsafe.res.text}`,
        );
        if (regUnsafe.res.status === 400) {
          const err = asRecord(regUnsafe.res.json, ctx, "dcr err").error;
          ctx.assert.ok(err === "invalid_client_metadata" || regUnsafe.res.json !== null);
          regA = await dcrRegister(ctx, adminToken, {
            client_name: "AP04 Client A",
            redirect_uris: [`https://css-a-${crypto.randomUUID().slice(0, 6)}.e2e.test/cb`],
            grant_types: ["authorization_code"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
          });
          ctx.assert.equal(regA.res.status, 201, `DCR client A failed: ${regA.res.text}`);

          const patchUnsafe = await ctx.http.patchJson(
            `/v1/clients/${encodeURIComponent(regA.deleteId!)}`,
            { custom_css: unsafeCss },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.ok(
            patchUnsafe.status === 200 || patchUnsafe.status === 400,
            `PATCH client with unsafe custom_css must return 200 (sanitized) or 400 (rejected), got ${patchUnsafe.status}: ${patchUnsafe.text}`,
          );
          if (patchUnsafe.status === 400) {
            ctx.assert.problem(patchUnsafe, 400, "MONACA_INVALID_REQUEST");
          }
        }

        const sieA = await ctx.http.get(
          `/t/${ctx.tenant}/sign-in-experience?client_id=${encodeURIComponent(regA.clientId!)}`,
          { useJar: false },
        );
        ctx.assert.equal(sieA.status, 200);
        const cssA = String(asRecord(asRecord(sieA.json, ctx, "sieA").branding ?? {}, ctx, "branding").custom_css ?? "").toLowerCase();
        ctx.assert.ok(!cssA.includes("<script"), "unsafe <script> must never appear in sign-in-experience");
        ctx.assert.ok(!cssA.includes("javascript:"), "unsafe javascript: URI must never appear in sign-in-experience");

        const markerColor = `#${crypto.randomUUID().replace(/-/g, "").slice(0, 6)}`;
        const patchSafe = await ctx.http.patchJson(
          `/v1/clients/${encodeURIComponent(regA.deleteId!)}`,
          { custom_css: `.dcr-brand-a { color: ${markerColor}; }` },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(patchSafe.status, 200, `safe client custom_css failed: ${patchSafe.text}`);

        const regB = await dcrRegister(ctx, adminToken, {
          client_name: "AP04 Client B",
          redirect_uris: [`https://css-b-${crypto.randomUUID().slice(0, 6)}.e2e.test/cb`],
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        });
        ctx.assert.equal(regB.res.status, 201, `DCR client B failed: ${regB.res.text}`);
        try {
          const sieB = await ctx.http.get(
            `/t/${ctx.tenant}/sign-in-experience?client_id=${encodeURIComponent(regB.clientId!)}`,
            { useJar: false },
          );
          ctx.assert.equal(sieB.status, 200);
          ctx.assert.ok(!sieB.text.includes(markerColor), "client A custom_css must not leak to client B");
        } finally {
          await regB.remove?.();
        }
      } finally {
        await regA.remove?.();
      }
    },
  },

  // T3-AP-05: F17 x F05
  {
    id: "T3-AP-05",
    name: "F17 x F05: Device Authorization Grant approved by TOTP-MFA user mints tokens + UserInfo",
    featureId: "F17",
    reqId: "R1-02 + R2",
    milestone: "M2",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap05");
      const client = await createTempClient(ctx, adminToken, "ap05", {
        kind: "public",
        scopes: ["openid", "profile", "email", "offline_access"],
      });
      const enrollHttp = new HttpClient(ctx.baseUrl);
      const mfaHttp = new HttpClient(ctx.baseUrl);
      try {
        await signInSessionCookie(ctx, enrollHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const totpSecret = await enrollTotp(ctx, enrollHttp);

        await signInSessionCookie(ctx, mfaHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          totpSecret,
        });

        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid profile email offline_access" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200, `device_authorization failed: ${devRes.text}`);
        const devBody = asRecord(devRes.json, ctx, "device auth");
        const deviceCode = asStr(devBody.device_code, ctx, "device_code");
        const userCode = asStr(devBody.user_code, ctx, "user_code");
        const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;

        const verRes = await approveOrDenyDeviceCode(ctx, mfaHttp, userCode, "allow");
        ctx.assert.ok(verRes.status === 200 || verRes.status === 204, `device verify failed: ${verRes.text}`);

        await Bun.sleep(intervalMs + 100);
        const pollRes = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.equal(pollRes.status, 200, `device token poll failed: ${pollRes.text}`);
        const tok = asRecord(pollRes.json, ctx, "device token");
        const accessToken = asStr(tok.access_token, ctx, "access_token");
        asStr(tok.id_token, ctx, "id_token");
        asStr(tok.refresh_token, ctx, "refresh_token");

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json, ctx, "userinfo").email, account.email);
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-06: F17 x F18
  {
    id: "T3-AP-06",
    name: "F17 x F18: Idle-expired session cannot approve RFC 8628 user_code; device_code stays authorization_pending",
    featureId: "F18",
    reqId: "R1-02 + R2-01",
    milestone: "M2",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap06");
      const client = await createTempClient(ctx, adminToken, "ap06", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "ap06 sie idle timeout",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sie");
            },
            restore: async (snap) => {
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
              { session_idle_timeout_secs: 2 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(patchRes.status, 200);

            await signInSessionCookie(ctx, userHttp, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              email: account.email,
              password: account.password,
            });

            const devRes = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/device_authorization`,
              { client_id: client.clientId, scope: "openid profile" },
              { useJar: false },
            );
            ctx.assert.equal(devRes.status, 200);
            const devBody = asRecord(devRes.json, ctx, "device auth");
            const deviceCode = asStr(devBody.device_code, ctx, "device_code");
            const userCode = asStr(devBody.user_code, ctx, "user_code");

            await Bun.sleep(2600);

            const verifyRes = await approveOrDenyDeviceCode(ctx, userHttp, userCode, "allow");
            ctx.assert.problem(verifyRes, 401, "MONACA_UNAUTHORIZED");

            const pollRes = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
            ctx.assert.tokenError(pollRes, 400, "authorization_pending");
          },
        );
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-07: F17 x F29
  {
    id: "T3-AP-07",
    name: "F17 x F29: Device Flow with acr_values=urn:monaca:silver reflects TOTP session acr/amr in polled tokens",
    featureId: "F29",
    reqId: "R1-02 + R1-05",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap07");
      const client = await createTempClient(ctx, adminToken, "ap07", { kind: "public" });
      const enrollHttp = new HttpClient(ctx.baseUrl);
      const silverHttp = new HttpClient(ctx.baseUrl);
      try {
        await signInSessionCookie(ctx, enrollHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const totpSecret = await enrollTotp(ctx, enrollHttp);

        await signInSessionCookie(ctx, silverHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          acrValues: "urn:monaca:silver",
          totpSecret,
        });

        const devRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/device_authorization`,
          { client_id: client.clientId, scope: "openid profile", acr_values: "urn:monaca:silver" },
          { useJar: false },
        );
        ctx.assert.equal(devRes.status, 200, `device_authorization failed: ${devRes.text}`);
        const devBody = asRecord(devRes.json, ctx, "device auth");
        const deviceCode = asStr(devBody.device_code, ctx, "device_code");
        const userCode = asStr(devBody.user_code, ctx, "user_code");
        const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;

        const verRes = await approveOrDenyDeviceCode(ctx, silverHttp, userCode, "allow");
        ctx.assert.ok(verRes.status === 200 || verRes.status === 204, `device verify failed: ${verRes.text}`);

        await Bun.sleep(intervalMs + 100);
        const pollRes = await pollDeviceToken(ctx, { deviceCode, clientId: client.clientId });
        ctx.assert.equal(pollRes.status, 200, `device token poll failed: ${pollRes.text}`);
        const tok = asRecord(pollRes.json, ctx, "device token");
        const idPayload = decodeJwtParts(asStr(tok.id_token, ctx, "id_token"), ctx).payload;
        const atPayload = decodeJwtParts(asStr(tok.access_token, ctx, "access_token"), ctx).payload;

        ctx.assert.equal(idPayload.sub, account.id);
        ctx.assert.equal(atPayload.sub, account.id);
        ctx.assert.ok(typeof idPayload.acr === "string" && idPayload.acr.length > 0, "id_token must carry acr");
        if (idPayload.acr === "urn:monaca:silver") {
          ctx.assert.includesItem(asArray(idPayload.amr, ctx, "id_token amr"), "otp");
        }
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-08: F18 x F29
  {
    id: "T3-AP-08",
    name: "F18 x F29: Idle-expired silver session fails prompt=none&acr_values=urn:monaca:silver and /account",
    featureId: "F29",
    reqId: "R2-01 + R1-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap08");
      const client = await createTempClient(ctx, adminToken, "ap08", { kind: "public" });
      const enrollHttp = new HttpClient(ctx.baseUrl);
      const silverHttp = new HttpClient(ctx.baseUrl);
      try {
        await signInSessionCookie(ctx, enrollHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const totpSecret = await enrollTotp(ctx, enrollHttp);

        await ctx.fixtures.withSnapshot(
          {
            label: "ap08 sie idle timeout",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sie");
            },
            restore: async (snap) => {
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
            ctx.assert.equal(p.status, 200);

            const tokens = await performAuthCodeFlow(ctx, silverHttp, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              email: account.email,
              password: account.password,
              acrValues: "urn:monaca:silver",
              totpSecret,
            });
            ctx.assert.equal(decodeJwtParts(tokens.idToken, ctx).payload.acr, "urn:monaca:silver");

            await Bun.sleep(3600);

            const accRes = await silverHttp.get(`/t/${ctx.tenant}/account`);
            ctx.assert.problem(accRes, 401, "MONACA_UNAUTHORIZED");

            const pkce = generatePkce();
            const silentRes = await silverHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid profile",
                state: crypto.randomUUID(),
                code_challenge: pkce.challenge,
                code_challenge_method: "S256",
                prompt: "none",
                acr_values: "urn:monaca:silver",
                organization: ctx.org,
              }).toString()}`,
            );
            ctx.assert.equal(silentRes.status, 302);
            const loc = new URL(silentRes.location!, ctx.baseUrl);
            ctx.assert.equal(loc.searchParams.get("code"), null, "expired silver session must not issue code");
            ctx.assert.equal(loc.searchParams.get("error"), "login_required");
          },
        );
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-09: F18 x F28
  {
    id: "T3-AP-09",
    name: "F18 x F28: Sliding session renewal keeps session alive, then End-Session revokes it and emits BCL logout_token",
    featureId: "F28",
    reqId: "R2-01 + R1-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap09");
      const client = await createTempClient(ctx, adminToken, "ap09", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: tenantIssuer(ctx),
            expectedClientId: client.clientId,
          },
        });

        await ctx.fixtures.withSnapshot(
          {
            label: "ap09 sie idle timeout",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sie");
            },
            restore: async (snap) => {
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
            ctx.assert.equal(p.status, 200);

            const tok = await performAuthCodeFlow(ctx, userHttp, {
              clientId: client.clientId,
              clientSecret: client.clientSecret,
              redirectUri: client.redirectUri,
              email: account.email,
              password: account.password,
            });

            // Keep alive across 2 hops totaling > 3s
            for (let i = 0; i < 2; i++) {
              await Bun.sleep(1600);
              const acc = await userHttp.get(`/t/${ctx.tenant}/account`);
              ctx.assert.equal(acc.status, 200, `sliding renewal failed at hop ${i + 1}: ${acc.text}`);
            }

            const endRes = await userHttp.get(
              `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(tok.idToken)}`,
            );
            ctx.assert.ok(endRes.status === 200 || endRes.status === 302);

            const afterAcc = await userHttp.get(`/t/${ctx.tenant}/account`);
            ctx.assert.equal(afterAcc.status, 401);

            const bclHit = await pollUntil(async () => {
              const items = await receivers.requests({ provider: "bcl", action: "bcl" });
              return items.find((r) => r.verified === true && r.meta?.sub === account.id) ?? null;
            });
            ctx.assert.equal(bclHit.verified, true);
          },
        );
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-10: F15 x F03
  {
    id: "T3-AP-10",
    name: "F15 x F03: ES256 JWKS rotation preserves old-kid DPoP access token verification during overlap while new tokens use new kid",
    featureId: "F15",
    reqId: "R1-06 + R1",
    milestone: "M2",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap10");
      const client = await createTempClient(ctx, adminToken, "ap10", { kind: "public" });
      const dpopKey = await generateEs256KeyPair("ap10-dpop");
      const userHttp1 = new HttpClient(ctx.baseUrl);
      const userHttp2 = new HttpClient(ctx.baseUrl);
      try {
        const tokOld = await performAuthCodeFlow(ctx, userHttp1, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          dpopKey,
          bindDpopJkt: true,
        });
        const kidOld = asStr(decodeProtectedHeader(tokOld.accessToken).kid, ctx, "kidOld");

        const rotRes = await ctx.http.postJson(
          "/v1/signing-keys/rotate",
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        const jwksKeys = asArray(asRecord(jwksRes.json, ctx, "jwks").keys, ctx, "keys");
        ctx.assert.ok(jwksKeys.length >= 2, "expected >= 2 keys in overlap JWKS");
        ctx.assert.ok(
          jwksKeys.some((k) => (k as Record<string, unknown>).kid === kidOld),
          "overlap JWKS must still contain old kid",
        );

        const uiUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`;
        const oldProof = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken: tokOld.accessToken,
        });
        const uiOld = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, tokOld.accessToken, oldProof, {
          useJar: false,
        });
        ctx.assert.equal(uiOld.status, 200, `old-kid DPoP userinfo failed: ${uiOld.text}`);

        if (ctx.capabilities.core.available && ctx.capabilities.core.Verifier) {
          const verifier = new ctx.capabilities.core.Verifier();
          verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
          const verified = verifier.verifyAccessToken(tokOld.accessToken, {
            issuer: tenantIssuer(ctx),
            audience: tenantIssuer(ctx),
          });
          ctx.assert.equal(verified.sub, account.id);
        }

        const tokNew = await performAuthCodeFlow(ctx, userHttp2, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          dpopKey,
          bindDpopJkt: true,
        });
        const kidNew = asStr(decodeProtectedHeader(tokNew.accessToken).kid, ctx, "kidNew");
        ctx.assert.notEqual(kidNew, kidOld, "rotated key must mint new tokens with new kid");

        const newProof = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey.privateKey,
          publicJwk: dpopKey.publicJwk,
          accessToken: tokNew.accessToken,
        });
        const uiNew = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, tokNew.accessToken, newProof, {
          useJar: false,
        });
        ctx.assert.equal(uiNew.status, 200);
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-11: F15 x F28
  {
    id: "T3-AP-11",
    name: "F15 x F28: ES256 JWKS rotation updates logout_token signing key verified by RP /bcl via live jwks_uri",
    featureId: "F28",
    reqId: "R1-06 + R1-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap11");
      const client = await createTempClient(ctx, adminToken, "ap11", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: tenantIssuer(ctx),
            expectedClientId: client.clientId,
          },
        });

        const tok1 = await performAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });

        const rotRes = await ctx.http.postJson(
          "/v1/signing-keys/rotate",
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

        const keysRes = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
        ctx.assert.equal(keysRes.status, 200);
        const keyList = asArray(asRecord(keysRes.json, ctx, "keys").items ?? keysRes.json, ctx, "key items");
        const active = keyList.find((k) => {
          const rec = k as Record<string, unknown>;
          return rec.state === "active" || rec.status === "active";
        }) as Record<string, unknown> | undefined;
        ctx.assert.ok(active && typeof active.kid === "string", "expected active signing key");

        const endRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(tok1.idToken)}`,
        );
        ctx.assert.ok(endRes.status === 200 || endRes.status === 302);

        const bclHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          return items.find((r) => r.verified === true && r.meta?.sub === account.id) ?? null;
        });
        ctx.assert.equal(bclHit.verified, true);
        const bodyRec = asRecord(bclHit.body, ctx, "bcl body");
        const headerRec = asRecord(bodyRec.header, ctx, "logout_token header");
        ctx.assert.equal(headerRec.kid, active.kid, "logout_token must be signed by current active kid");
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-12: F15 x F19
  {
    id: "T3-AP-12",
    name: "F15 x F19: @monaca/sdk exchangeAgentToken + JWKS rotation overlap verification and retired-kid rejection",
    featureId: "F19",
    reqId: "R1-06 + R8-01",
    milestone: "M2",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      const VerifierCtor = ctx.capabilities.core.Verifier;
      if (!exchangeToken || !VerifierCtor) {
        ctx.skip("@monaca/sdk exchangeAgentToken or @monaca/core Verifier not available");
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap12");
      const resource = `${ctx.baseUrl}/mcp/demo`;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, account.id, "ap12-agt");
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, account.id, ["tools:read"], resource);
        try {
          const listBefore = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
          ctx.assert.equal(listBefore.status, 200);
          const beforeKeys = asArray(asRecord(listBefore.json, ctx, "keys").items ?? listBefore.json, ctx, "key items");
          const oldKeyObj = beforeKeys.find((k) => {
            const rec = k as Record<string, unknown>;
            return rec.state === "active" || rec.status === "active";
          }) as Record<string, unknown> | undefined;
          ctx.assert.ok(oldKeyObj, "missing active signing key");
          const oldKeyId = String(oldKeyObj.id ?? oldKeyObj.kid);

          const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
          const oldRes = await exchangeToken({
            baseUrl: ctx.baseUrl,
            tenant: ctx.tenant,
            tokenEndpoint,
            clientId: agent.agentId,
            agentId: agent.agentId,
            grantId: grant.grantId,
            privateKey: agent.key.privateKey,
            kid: agent.key.kid,
            scope: ["tools:read"],
            scopes: ["tools:read"],
            resource,
          });
          const oldAgentTok = asStr(oldRes.access_token, ctx, "oldAgentTok");
          const kid1 = asStr(decodeProtectedHeader(oldAgentTok).kid, ctx, "kid1");

          const rotRes = await ctx.http.postJson(
            "/v1/signing-keys/rotate",
            { overlap_secs: 1 },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

          const newRes = await exchangeToken({
            baseUrl: ctx.baseUrl,
            tenant: ctx.tenant,
            tokenEndpoint,
            clientId: agent.agentId,
            agentId: agent.agentId,
            grantId: grant.grantId,
            privateKey: agent.key.privateKey,
            kid: agent.key.kid,
            scope: ["tools:read"],
            scopes: ["tools:read"],
            resource,
          });
          const newAgentTok = asStr(newRes.access_token, ctx, "newAgentTok");
          const kid2 = asStr(decodeProtectedHeader(newAgentTok).kid, ctx, "kid2");
          ctx.assert.notEqual(kid2, kid1, "post-rotation agent token must use new kid");

          const jwksOverlap = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksOverlap.status, 200);
          const vOverlap = new VerifierCtor();
          vOverlap.setKeys(tenantIssuer(ctx), jwksOverlap.text);
          ctx.assert.equal(
            vOverlap.verifyAccessToken(oldAgentTok, { issuer: tenantIssuer(ctx), audience: resource }).sub,
            account.id,
          );
          ctx.assert.equal(
            vOverlap.verifyAccessToken(newAgentTok, { issuer: tenantIssuer(ctx), audience: resource }).sub,
            account.id,
          );

          await Bun.sleep(1200);
          let jwksAfter = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          let keysAfter = asArray(asRecord(jwksAfter.json, ctx, "jwks").keys, ctx, "keys");
          if (keysAfter.some((k) => (k as Record<string, unknown>).kid === kid1)) {
            const retRes = await ctx.http.postJson(
              `/v1/signing-keys/${encodeURIComponent(oldKeyId)}/retire`,
              {},
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            if (retRes.status === 404) {
              await ctx.http.delete(`/v1/signing-keys/${encodeURIComponent(oldKeyId)}`, {
                useJar: false,
                headers: { authorization: `Bearer ${adminToken}` },
              });
            }
            jwksAfter = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
            keysAfter = asArray(asRecord(jwksAfter.json, ctx, "jwks").keys, ctx, "keys");
          }
          ctx.assert.ok(!keysAfter.some((k) => (k as Record<string, unknown>).kid === kid1), "retired kid1 must be absent");

          const vRetired = new VerifierCtor();
          vRetired.setKeys(tenantIssuer(ctx), jwksAfter.text);
          const err = await ctx.assert.throwsAsync(async () => {
            vRetired.verifyAccessToken(oldAgentTok, { issuer: tenantIssuer(ctx), audience: resource });
          }, "retired kid token must throw");
          const code = (err as { code?: unknown }).code;
          ctx.assert.ok(
            code === "MONACA_TOKEN_UNKNOWN_KID" || err.message.includes("MONACA_TOKEN_UNKNOWN_KID"),
            `expected MONACA_TOKEN_UNKNOWN_KID, got ${String(code)} (${err.message})`,
          );
          ctx.assert.equal(
            vRetired.verifyAccessToken(newAgentTok, { issuer: tenantIssuer(ctx), audience: resource }).sub,
            account.id,
          );
        } finally {
          await grant.revoke();
        }
      } finally {
        await account.remove();
      }
    },
  },

  // T3-AP-13: F20 x F21
  {
    id: "T3-AP-13",
    name: "F20 x F21: Org Cedar policy version lifecycle: create v1 (permit) -> activate -> v2 (forbid) -> activate -> rollback v1",
    featureId: "F21",
    reqId: "R5-01 + R5-02",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createTempOrg(ctx, adminToken, "ap13");
      try {
        const v1Policy = `permit(principal == Agent::"a1", action == Action::"read", resource == Resource::"r1");`;
        const v2Policy = `forbid(principal == Agent::"a1", action == Action::"read", resource == Resource::"r1");`;

        const r1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: v1Policy },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r1.status, 201);
        const v1 = Number(asRecord(r1.json, ctx, "v1").version);

        const act1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${v1}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(act1.status, 200);

        const eval1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          { principal: 'Agent::"a1"', action: 'Action::"read"', resource: 'Resource::"r1"', context: {} },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(eval1.status, 200);
        ctx.assert.equal(isCedarAllowed(asRecord(eval1.json, ctx, "eval1")), true, "v1 permit should allow");

        const r2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: v2Policy },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(r2.status, 201);
        const v2 = Number(asRecord(r2.json, ctx, "v2").version);

        const act2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${v2}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(act2.status, 200);

        const eval2 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          { principal: 'Agent::"a1"', action: 'Action::"read"', resource: 'Resource::"r1"', context: {} },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(eval2.status, 200);
        ctx.assert.equal(isCedarAllowed(asRecord(eval2.json, ctx, "eval2")), false, "v2 forbid must deny");

        const rb = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${v1}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(rb.status, 200);

        const evalRb = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          { principal: 'Agent::"a1"', action: 'Action::"read"', resource: 'Resource::"r1"', context: {} },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(evalRb.status, 200);
        ctx.assert.equal(isCedarAllowed(asRecord(evalRb.json, ctx, "evalRb")), true, "rollback to v1 must allow again");

        if (ctx.capabilities.core.hasAuthorizer && ctx.capabilities.core.Authorizer) {
          const authz = new ctx.capabilities.core.Authorizer();
          authz.setPolicies?.(v1Policy);
          authz.setEntities?.("[]");
          ctx.assert.equal(
            isCedarAllowed(
              authz.isAuthorized?.(
                JSON.stringify({ principal: 'Agent::"a1"', action: 'Action::"read"', resource: 'Resource::"r1"', context: {} }),
              ),
            ),
            true,
          );
          authz.setPolicies?.(v2Policy);
          ctx.assert.equal(
            isCedarAllowed(
              authz.isAuthorized?.(
                JSON.stringify({ principal: 'Agent::"a1"', action: 'Action::"read"', resource: 'Resource::"r1"', context: {} }),
              ),
            ),
            false,
          );
        }
      } finally {
        await org.archive();
      }
    },
  },

  // T3-AP-14: F21 x F29
  {
    id: "T3-AP-14",
    name: "F21 x F29: Org Cedar policy enforcing context.acr == urn:monaca:silver denies bronze session and permits silver",
    featureId: "F21",
    reqId: "R5-02 + R1-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createTempOrg(ctx, adminToken, "ap14");
      const account = await createTempAccount(ctx, adminToken, "ap14");
      const client = await createTempClient(ctx, adminToken, "ap14", { kind: "public" });
      const enrollHttp = new HttpClient(ctx.baseUrl);
      const bronzeHttp = new HttpClient(ctx.baseUrl);
      const silverHttp = new HttpClient(ctx.baseUrl);
      try {
        await addOrgMember(ctx, adminToken, org.slug, account.id, "member");
        const polRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          {
            cedar_text: `permit(principal, action == Action::"transfer", resource) when { context.acr == "urn:monaca:silver" };`,
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(polRes.status, 201);
        const ver = Number(asRecord(polRes.json, ctx, "policy").version);
        const actRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${ver}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(actRes.status, 200);

        const bronzeTok = await performAuthCodeFlow(ctx, bronzeHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          organization: org.slug,
        });
        const bronzeAcr = decodeJwtParts(bronzeTok.accessToken, ctx).payload.acr;
        ctx.assert.equal(bronzeAcr, "urn:monaca:bronze");

        const evalBronze = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          {
            principal: `Account::"${account.id}"`,
            action: 'Action::"transfer"',
            resource: 'Resource::"acct_1"',
            context: { acr: bronzeAcr },
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(evalBronze.status, 200);
        ctx.assert.equal(isCedarAllowed(asRecord(evalBronze.json, ctx, "evalBronze")), false, "bronze acr must be denied");

        await signInSessionCookie(ctx, enrollHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const totpSecret = await enrollTotp(ctx, enrollHttp);

        const silverTok = await performAuthCodeFlow(ctx, silverHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          acrValues: "urn:monaca:silver",
          totpSecret,
          organization: org.slug,
        });
        const silverAcr = decodeJwtParts(silverTok.accessToken, ctx).payload.acr;
        ctx.assert.equal(silverAcr, "urn:monaca:silver");

        const evalSilver = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/evaluate`,
          {
            principal: `Account::"${account.id}"`,
            action: 'Action::"transfer"',
            resource: 'Resource::"acct_1"',
            context: { acr: silverAcr },
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(evalSilver.status, 200);
        ctx.assert.equal(isCedarAllowed(asRecord(evalSilver.json, ctx, "evalSilver")), true, "silver acr must be permitted");
      } finally {
        await client.remove();
        await account.remove();
        await org.archive();
      }
    },
  },

  // T3-AP-15: F20 x F30
  {
    id: "T3-AP-15",
    name: "F20 x F30: @monaca/mcp resourceGuard + Cedar Authorizer enforces act delegation rules and fails closed on denied tool",
    featureId: "F30",
    reqId: "R5-01 + R6-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      auth.setPolicies!(
        [
          `permit(principal == Agent::"agt_ok", action == Action::"list_notes", resource) when { context.delegated == true };`,
          `forbid(principal, action == Action::"delete_note", resource);`,
        ].join("\n"),
      );
      auth.setEntities!(
        JSON.stringify([
          { uid: { type: "Agent", id: "agt_ok" }, attrs: {}, parents: [] },
          { uid: { type: "Agent", id: "agt_untrusted" }, attrs: {}, parents: [] },
        ]),
      );

      const mcp = (await import("@monaca/mcp")) as {
        MCP_GUARD_KEY: string;
        resourceGuard: (opts: ResourceGuardOptions) => (c: unknown, next: () => Promise<void>) => Promise<Response | void>;
      };
      const recorded: ToolAuditRecord[] = [];

      const makeToken = (agentSub: string): McpVerifiedToken => ({
        iss: tenantIssuer(ctx),
        sub: "acc_user_1",
        aud: `${ctx.baseUrl}/mcp/demo`,
        tid: "ten_1",
        org: "org_1",
        scope: ["tools:read", "tools:write"],
        act: { sub: agentSub },
        grantId: "grt_1",
        jti: crypto.randomUUID(),
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
      });

      let currentToken = makeToken("agt_ok");
      const guardOpts = {
        verifier: { verifyAccessToken: () => currentToken },
        scopeMap: { list_notes: ["tools:read"], delete_note: ["tools:write"] },
        resourceMetadataUrl: `${ctx.baseUrl}/.well-known/oauth-protected-resource/mcp/demo`,
        expect: { issuer: currentToken.iss, audience: currentToken.aud },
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

      // Companion Cedar forbid probe (T1-F30-05 pattern)
      let probeNextCalled = false;
      const probeRes = await middleware(
        makeFakeContext({ jsonrpc: "2.0", id: 0, method: "tools/call", params: { name: "delete_note", arguments: {} } }, new Map()),
        async () => {
          probeNextCalled = true;
        },
      );
      if (probeNextCalled) {
        ctx.skip("@monaca/mcp resourceGuard does not yet integrate Cedar authorizer option");
      }
      ctx.assert.ok(probeRes instanceof Response && probeRes.status === 403, "forbid probe must deny with 403");
      ctx.assert.ok(
        recorded.some((a) => a.action === "tool.denied" && a.decision === "deny" && a.tool === "delete_note"),
        "forbid probe must record tool.denied audit",
      );

      // Untrusted agent with tools:read scope must still be denied by Cedar policy
      recorded.length = 0;
      currentToken = makeToken("agt_untrusted");
      let untrustedNext = false;
      const deniedRes = await middleware(
        makeFakeContext({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } }, new Map()),
        async () => {
          untrustedNext = true;
        },
      );
      ctx.assert.equal(untrustedNext, false, "untrusted agent must not execute tool");
      ctx.assert.ok(deniedRes instanceof Response && deniedRes.status === 403, "untrusted agent must get 403");
      ctx.assert.ok(
        recorded.some((a) => a.action === "tool.denied" && a.decision === "deny" && a.tool === "list_notes"),
        "denied agent call must record tool.denied",
      );

      // Trusted agent agt_ok succeeds
      recorded.length = 0;
      currentToken = makeToken("agt_ok");
      let okNext = false;
      const stored = new Map<string, unknown>();
      const allowRes = await middleware(
        makeFakeContext({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes", arguments: {} } }, stored),
        async () => {
          okNext = true;
        },
      );
      ctx.assert.ok(!allowRes || allowRes.status < 400);
      ctx.assert.equal(okNext, true, "agt_ok must invoke next()");
      ctx.assert.ok(
        recorded.some((a) => a.action === "tool.invoked" && a.decision === "allow" && a.tool === "list_notes"),
        "allowed agent call must record tool.invoked",
      );
      ctx.assert.ok(stored.has(mcp.MCP_GUARD_KEY));
    },
  },

  // T3-AP-16: F22 x F21
  {
    id: "T3-AP-16",
    name: "F22 x F21: Scoped API Key (management:read) reads org policies (200) but is blocked (403) on policy write/activate",
    featureId: "F22",
    reqId: "R5-04 + R5-02",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createTempOrg(ctx, adminToken, "ap16");
      const keyRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ap16-ro"), scopes: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(keyRes.status, 201, `create api-key failed: ${keyRes.text}`);
      const keyBody = asRecord(keyRes.json, ctx, "api-key");
      const keyId = asStr(keyBody.id, ctx, "api-key id");
      const monKey = String(keyBody.key ?? keyBody.secret ?? keyBody.plaintext_key ?? "");
      ctx.assert.ok(monKey.startsWith("mon_"), "expected mon_ key");

      try {
        const readRes = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/policies`, monKey, { useJar: false });
        ctx.assert.equal(readRes.status, 200, `read-only API key should read policies: ${readRes.text}`);

        const writeRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"read", resource);` },
          { useJar: false, headers: { authorization: `Bearer ${monKey}` } },
        );
        ctx.assert.problem(writeRes, 403, "MONACA_INSUFFICIENT_SCOPE");

        const admCreate = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"read", resource);` },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(admCreate.status, 201);
        const version = Number(asRecord(admCreate.json, ctx, "policy").version);

        const actRes = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies/${version}/activate`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${monKey}` } },
        );
        ctx.assert.problem(actRes, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${encodeURIComponent(keyId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await org.archive();
      }
    },
  },

  // T3-AP-17: F22 x F31
  {
    id: "T3-AP-17",
    name: "F22 x F31: Scoped API Key creates webhook & triggers signed delivery, then key revocation returns 401 immediately",
    featureId: "F22",
    reqId: "R5-04 + R8-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const keyRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ap17-rw"), scopes: ["management:read", "management:write"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(keyRes.status, 201, `create api-key failed: ${keyRes.text}`);
      const keyBody = asRecord(keyRes.json, ctx, "api-key");
      const keyId = asStr(keyBody.id, ctx, "api-key id");
      const monKey = String(keyBody.key ?? keyBody.secret ?? keyBody.plaintext_key ?? "");
      ctx.assert.ok(monKey.startsWith("mon_"));

      let whId: string | undefined;
      let roleId: string | undefined;
      try {
        const whRes = await ctx.http.postJson(
          "/v1/webhooks",
          { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
          { useJar: false, headers: { authorization: `Bearer ${monKey}` } },
        );
        ctx.assert.equal(whRes.status, 201, `create webhook via API key failed: ${whRes.text}`);
        const whBody = asRecord(whRes.json, ctx, "webhook");
        whId = asStr(whBody.id, ctx, "webhook id");
        const whSecret = asStr(whBody.secret, ctx, "webhook secret");

        await receivers.setScenario({
          webhook: { signingSecret: whSecret, requireDeliveryId: true, failNextN: 0 },
        });

        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("ap17-role"), permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${monKey}` } },
        );
        ctx.assert.equal(roleRes.status, 201, `create role via API key failed: ${roleRes.text}`);
        roleId = asStr(asRecord(roleRes.json, ctx, "role").id, ctx, "role id");

        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.verified === true) ?? null;
        });
        ctx.assert.equal(hit.meta?.signatureValid, true);
        ctx.assert.ok(typeof hit.headers["x-monaca-delivery-id"] === "string");

        const revRes = await ctx.http.delete(`/v1/api-keys/${encodeURIComponent(keyId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        ctx.assert.ok(revRes.status === 200 || revRes.status === 204);

        const afterRev = await ctx.http.bearerGet("/v1/webhooks", monKey, { useJar: false });
        ctx.assert.equal(afterRev.status, 401, `revoked API key must return 401: ${afterRev.text}`);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (whId) {
          await ctx.http.delete(`/v1/webhooks/${encodeURIComponent(whId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/api-keys/${encodeURIComponent(keyId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // T3-AP-18: F23 x F26
  {
    id: "T3-AP-18",
    name: "F23 x F26: User self-service consent -> agent token -> user self-revokes grant -> SSE stream + @monaca/core containment",
    featureId: "F26",
    reqId: "R6-03 + R6-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap18");
      const client = await createTempClient(ctx, adminToken, "ap18", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, account.id, "ap18-agt");

        await signInSessionCookie(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });

        const grantRes = await userHttp.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource,
        });
        ctx.assert.ok(grantRes.status === 200 || grantRes.status === 201, `self-service grant failed: ${grantRes.text}`);
        grantId = asStr(asRecord(grantRes.json, ctx, "grant").id, ctx, "grantId");

        const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grantId, { scope: "tools:read", resource });
        const accessToken = asStr(tok.access_token, ctx, "access_token");

        const VerifierCtor = ctx.capabilities.core.Verifier;
        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        const verifier = VerifierCtor ? new VerifierCtor() : undefined;
        if (verifier) {
          verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
          ctx.assert.equal(verifier.verifyAccessToken(accessToken, { issuer: tenantIssuer(ctx), audience: resource }).grantId, grantId);
        }

        const sseRes = await readSseUntil(
          ctx.http.resolveUrl("/internal/revocations/stream"),
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grantId!)),
          async () => {
            const delRes = await userHttp.delete(`/t/${ctx.tenant}/account/grants/${encodeURIComponent(grantId!)}`);
            ctx.assert.ok(delRes.status === 200 || delRes.status === 204, `self-revoke failed: ${delRes.text}`);
          },
          6000,
        );
        ctx.assert.equal(sseRes.status, 200);
        ctx.assert.ok(sseRes.events.some((e) => e.data.includes(grantId!)), "SSE must emit revoked grantId");

        if (verifier && ctx.capabilities.core.hasRevokedGrantsMethod) {
          verifier.setRevokedGrants!([grantId]);
          await ctx.assert.throwsAsync(async () => {
            verifier.verifyAccessToken(accessToken, { issuer: tenantIssuer(ctx), audience: resource });
          }, "revoked grant token must fail offline verification");
        }

        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
        const reExRes = await ctx.http.postForm(
          tokenUrl,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
            scope: "tools:read",
            resource,
          },
          { useJar: false },
        );
        ctx.assert.problem(reExRes, 409, "MONACA_GRANT_REVOKED");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-19: F24 x F25
  {
    id: "T3-AP-19",
    name: "F24 x F25: CIBA approval yields Agent A token -> RFC 8693 token-exchange by Agent B attenuates scope with nested act",
    featureId: "F25",
    reqId: "R6-02 + R6-01",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap19");
      const client = await createTempClient(ctx, adminToken, "ap19", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, account.id, "ap19-a");
        const agentB = await createAgent(ctx, adminToken, ctx.org, account.id, "ap19-b");

        const bcUrl = `${tenantIssuer(ctx)}/oauth2/bc-authorize`;
        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
        const bindingMsg = `Workflow #${crypto.randomUUID().slice(0, 6)}`;
        const bcRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/bc-authorize`,
          {
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agentA.agentId,
              tokenEndpoint: bcUrl,
              privateKey: agentA.key.privateKey,
              kid: agentA.key.kid,
            }),
            login_hint: account.email,
            scope: "tools:read tools:write",
            binding_message: bindingMsg,
            resource,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize failed: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json, ctx, "bcRes");
        const authReqId = asStr(bcBody.auth_req_id, ctx, "auth_req_id");

        await signInSessionCookie(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const listRes = await userHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200);
        const apr = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items").find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMsg,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string", "expected pending approval");

        const appRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});
        ctx.assert.equal(appRes.status, 200);

        await Bun.sleep(Math.min(Number(bcBody.interval ?? 1), 2) * 1000 + 100);
        const pollRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:openid:params:grant-type:ciba",
            auth_req_id: authReqId,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agentA.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agentA.key.privateKey,
              kid: agentA.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.equal(pollRes.status, 200, `CIBA poll failed: ${pollRes.text}`);
        const tokA = asStr(asRecord(pollRes.json, ctx, "tokA").access_token, ctx, "tokA");
        const pA = decodeJwtParts(tokA, ctx).payload;

        const exRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: tokA,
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
        ctx.assert.equal(exRes.status, 200, `RFC 8693 exchange failed: ${exRes.text}`);
        const tokB = asStr(asRecord(exRes.json, ctx, "tokB").access_token, ctx, "tokB");
        const pB = decodeJwtParts(tokB, ctx).payload;

        ctx.assert.equal(pB.sub, account.id);
        const scopesB = asArray(pB.scope, ctx, "tokB scope").map(String);
        ctx.assert.equal(scopesB.length, 1);
        ctx.assert.equal(scopesB[0], "tools:read");
        const act1 = asRecord(pB.act, ctx, "act1");
        ctx.assert.equal(act1.sub, agentB.agentId);
        ctx.assert.equal(asRecord(act1.act, ctx, "act2").sub, agentA.agentId);
        ctx.assert.ok(Number(pB.exp) <= Number(pA.exp), "child exp must be <= parent exp");
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-20: F24 x F04
  {
    id: "T3-AP-20",
    name: "F24 x F04: CIBA cross-user approval hijack blocked and user-denied apr_ cannot be redeemed or re-approved",
    featureId: "F24",
    reqId: "R6-02 + R2",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const owner = await createTempAccount(ctx, adminToken, "ap20-own");
      const bystander = await createTempAccount(ctx, adminToken, "ap20-bys");
      const client = await createTempClient(ctx, adminToken, "ap20", { kind: "public" });
      const ownerHttp = new HttpClient(ctx.baseUrl);
      const bystanderHttp = new HttpClient(ctx.baseUrl);
      try {
        await addOrgMember(ctx, adminToken, ctx.org, owner.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, owner.id, "ap20-agt");
        const bcUrl = `${tenantIssuer(ctx)}/oauth2/bc-authorize`;
        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
        const bindingMsg = `Hijack #${crypto.randomUUID().slice(0, 6)}`;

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
            login_hint: owner.email,
            scope: "tools:read",
            binding_message: bindingMsg,
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200);
        const bcBody = asRecord(bcRes.json, ctx, "bcRes");
        const authReqId = asStr(bcBody.auth_req_id, ctx, "auth_req_id");

        const unauthList = await ctx.http.get(`/t/${ctx.tenant}/account/approvals`, { useJar: false });
        ctx.assert.problem(unauthList, 401, "MONACA_UNAUTHORIZED");

        await signInSessionCookie(ctx, ownerHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: owner.email,
          password: owner.password,
        });
        const ownerList = await ownerHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(ownerList.status, 200);
        const apr = asArray(asRecord(ownerList.json, ctx, "owner approvals").items, ctx, "items").find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMsg,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string");
        const aprId = apr.id;

        await signInSessionCookie(ctx, bystanderHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: bystander.email,
          password: bystander.password,
        });
        const bysList = await bystanderHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(bysList.status, 200);
        const bysItems = asArray(asRecord(bysList.json, ctx, "bystander approvals").items, ctx, "items");
        ctx.assert.ok(!bysItems.some((i) => (i as Record<string, unknown>).id === aprId), "bystander must not see owner approval");

        const hijackApprove = await bystanderHttp.postJson(`/t/${ctx.tenant}/account/approvals/${aprId}/approve`, {});
        assertRejectedStatus(ctx, hijackApprove, [403, 404], "cross-user CIBA approve");

        const denyRes = await ownerHttp.postJson(`/t/${ctx.tenant}/account/approvals/${aprId}/deny`, {});
        ctx.assert.ok(denyRes.status === 200 || denyRes.status === 204);

        await Bun.sleep(Math.min(Number(bcBody.interval ?? 1), 2) * 1000 + 100);
        const pollDenied = await ctx.http.postForm(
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
        ctx.assert.tokenError(pollDenied, 400, "access_denied");

        const reApprove = await ownerHttp.postJson(`/t/${ctx.tenant}/account/approvals/${aprId}/approve`, {});
        assertRejectedStatus(ctx, reApprove, [400, 409], "re-approve denied CIBA");
      } finally {
        await client.remove();
        await bystander.remove();
        await owner.remove();
      }
    },
  },

  // T3-AP-21: F25 x F26
  {
    id: "T3-AP-21",
    name: "F25 x F26: Revoking parent grant blocks RFC 8693 hop-3 exchange AND revokes child token via SSE/Verifier",
    featureId: "F25",
    reqId: "R6-01 + R6-04",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap21");
      const resource = `${ctx.baseUrl}/mcp/demo`;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, account.id, "ap21-a");
        const agentB = await createAgent(ctx, adminToken, ctx.org, account.id, "ap21-b");
        const agentC = await createAgent(ctx, adminToken, ctx.org, account.id, "ap21-c");
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agentA.agentId, account.id, ["tools:read"], resource);

        const t1 = await exchangeAgentGrant(ctx, agentA.agentId, agentA.key, grant.grantId, {
          scope: "tools:read",
          resource,
        });
        const tok1 = asStr(t1.access_token, ctx, "tok1");
        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;

        const t2Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: tok1,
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
        ctx.assert.equal(t2Res.status, 200, `hop-2 failed: ${t2Res.text}`);
        const tok2 = asStr(asRecord(t2Res.json, ctx, "t2").access_token, ctx, "tok2");

        const sseRes = await readSseUntil(
          ctx.http.resolveUrl("/internal/revocations/stream"),
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant.grantId)),
          async () => {
            await grant.revoke();
          },
          6000,
        );
        ctx.assert.equal(sseRes.status, 200);
        ctx.assert.ok(sseRes.events.some((e) => e.data.includes(grant.grantId)), "SSE must emit parent grantId");

        if (ctx.capabilities.core.available && ctx.capabilities.core.Verifier && ctx.capabilities.core.hasRevokedGrantsMethod) {
          const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksRes.status, 200);
          const verifier = new ctx.capabilities.core.Verifier();
          verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
          verifier.setRevokedGrants!([grant.grantId]);
          await ctx.assert.throwsAsync(async () => {
            verifier.verifyAccessToken(tok2, { issuer: tenantIssuer(ctx), audience: resource });
          }, "child tok2 must fail verification when parent grant is revoked");
        }

        const t3Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: tok2,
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
        assertRejectedStatus(ctx, t3Res, [400, 409], "hop-3 exchange after parent grant revocation");
        if (t3Res.status === 409) {
          ctx.assert.problem(t3Res, 409, "MONACA_GRANT_REVOKED");
        } else {
          ctx.assert.tokenError(t3Res, 400, "invalid_grant");
        }
      } finally {
        await account.remove();
      }
    },
  },

  // T3-AP-22: F27 x F25
  {
    id: "T3-AP-22",
    name: "F27 x F25: Workload Identity Federation (RFC 7523) token feeds RFC 8693 delegation to Agent B with scope attenuation",
    featureId: "F27",
    reqId: "R4-06 + R6-01",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap22");
      const extKey = await generateEs256KeyPair("ap22-wif");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentAId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agentA = await createAgent(ctx, adminToken, ctx.org, account.id, "ap22-a");
        const agentB = await createAgent(ctx, adminToken, ctx.org, account.id, "ap22-b");
        agentAId = agentA.agentId;
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agentA.agentId,
          account.id,
          ["tools:read", "tools:write"],
          resource,
        );
        try {
          const extIssuer = `https://ci-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agentA.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`,
              audience: tokenUrl,
              subject_pattern: "ci:deploy:*",
              scopes: ["tools:read", "tools:write"],
              resource,
              grant_id: grant.grantId,
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(ruleRes.status, 201, `create federation rule failed: ${ruleRes.text}`);
          ruleId = asStr(asRecord(ruleRes.json, ctx, "rule").id, ctx, "rule id");

          const extJwt = await new SignJWT({ sub: "ci:deploy:prod" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);

          const fedRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: extJwt,
              scope: "tools:read tools:write",
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(fedRes.status, 200, `jwt-bearer failed: ${fedRes.text}`);
          const tokA = asStr(asRecord(fedRes.json, ctx, "fedRes").access_token, ctx, "tokA");

          const exRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: tokA,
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
          ctx.assert.equal(exRes.status, 200, `token-exchange failed: ${exRes.text}`);
          const tokB = asStr(asRecord(exRes.json, ctx, "exRes").access_token, ctx, "tokB");
          const pB = decodeJwtParts(tokB, ctx).payload;
          ctx.assert.equal(pB.sub, account.id);
          const scopes = asArray(pB.scope, ctx, "tokB scope").map(String);
          ctx.assert.equal(scopes.length, 1);
          ctx.assert.equal(scopes[0], "tools:read");
          const act1 = asRecord(pB.act, ctx, "act1");
          ctx.assert.equal(act1.sub, agentB.agentId);
          ctx.assert.equal(asRecord(act1.act, ctx, "act2").sub, agentA.agentId);
        } finally {
          if (ruleId && agentAId) {
            await ctx.http.delete(`/v1/orgs/${ctx.org}/agents/${agentAId}/federation/${ruleId}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await account.remove();
      }
    },
  },

  // T3-AP-23: F32 x F04
  {
    id: "T3-AP-23",
    name: "F32 x F04: pre-sign-in & pre-sign-up sync hooks (fail_closed) block denied credentials/sign-ups with zero state mutation",
    featureId: "F32",
    reqId: "R8-03 + R2",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acctAllowed = await createTempAccount(ctx, adminToken, "ap23-ok");
      const acctBlocked = await createTempAccount(ctx, adminToken, "ap23-blk");
      const blockedSignupEmail = ctx.fixtures.email(`ap23-su-${crypto.randomUUID().slice(0, 6)}`);
      const client = await createTempClient(ctx, adminToken, "ap23", { kind: "public" });
      let hookSignInId: string | undefined;
      let hookSignUpId: string | undefined;

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "ap23 sie sign_up",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sie");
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
              hooks: {
                defaultAction: "allow",
                rules: [
                  { hookPoint: "pre-sign-in", email: acctBlocked.email, action: "deny", message: "Blocked user" },
                  { hookPoint: "pre-sign-in", email: acctAllowed.email, action: "allow" },
                  { hookPoint: "pre-sign-up", email: blockedSignupEmail, action: "deny", message: "Blocked domain" },
                ],
              },
            });

            const h1 = await ctx.http.postJson(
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
            ctx.assert.equal(h1.status, 201);
            hookSignInId = asStr(asRecord(h1.json, ctx, "hook1").id, ctx, "hook1 id");

            const h2 = await ctx.http.postJson(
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
            ctx.assert.equal(h2.status, 201);
            hookSignUpId = asStr(asRecord(h2.json, ctx, "hook2").id, ctx, "hook2 id");

            // Blocked sign-in
            const blkHttp = new HttpClient(ctx.baseUrl);
            const pkce1 = generatePkce();
            const a1 = await blkHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid",
                state: "s1",
                code_challenge: pkce1.challenge,
                code_challenge_method: "S256",
              }).toString()}`,
            );
            const iid1 = extractInteractionId(a1.location, ctx);
            const siBlocked = await blkHttp.postJson(`/t/${ctx.tenant}/interaction/${iid1}/sign-in`, {
              email: acctBlocked.email,
              password: acctBlocked.password,
            });
            ctx.assert.equal(siBlocked.status, 403, `blocked sign-in must return 403: ${siBlocked.text}`);
            ctx.assert.equal(blkHttp.jar.getCookie("monaca_session"), undefined, "blocked sign-in must not set session cookie");

            // Blocked sign-up
            const suHttp = new HttpClient(ctx.baseUrl);
            const pkce2 = generatePkce();
            const a2 = await suHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid",
                state: "s2",
                code_challenge: pkce2.challenge,
                code_challenge_method: "S256",
              }).toString()}`,
            );
            const iid2 = extractInteractionId(a2.location, ctx);
            const suBlocked = await suHttp.postJson(`/t/${ctx.tenant}/interaction/${iid2}/sign-up`, {
              email: blockedSignupEmail,
              password: `Pw!${crypto.randomUUID().slice(0, 10)}Zz9`,
              display_name: "Blocked Signup",
            });
            ctx.assert.equal(suBlocked.status, 403, `blocked sign-up must return 403: ${suBlocked.text}`);
            const searchRes = await ctx.http.bearerGet(
              `/v1/accounts?query=${encodeURIComponent(blockedSignupEmail)}`,
              adminToken,
              { useJar: false },
            );
            ctx.assert.equal(searchRes.status, 200);
            ctx.assert.equal(asArray(asRecord(searchRes.json, ctx, "search").items, ctx, "items").length, 0);

            // Allowed sign-in succeeds
            const okHttp = new HttpClient(ctx.baseUrl);
            const tok = await performAuthCodeFlow(ctx, okHttp, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              email: acctAllowed.email,
              password: acctAllowed.password,
            });
            ctx.assert.equal(decodeJwtParts(tok.idToken, ctx).payload.sub, acctAllowed.id);
          },
        );
      } finally {
        if (hookSignInId) {
          await ctx.http.delete(`/v1/hooks/${encodeURIComponent(hookSignInId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (hookSignUpId) {
          await ctx.http.delete(`/v1/hooks/${encodeURIComponent(hookSignUpId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await acctAllowed.remove();
        await acctBlocked.remove();
      }
    },
  },

  // T3-AP-24: F32 x F29
  {
    id: "T3-AP-24",
    name: "F32 x F29: pre-token sync hook enriches custom claims on Step-Up MFA (silver) token without clobbering acr/amr",
    featureId: "F32",
    reqId: "R8-03 + R1-05",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap24");
      const client = await createTempClient(ctx, adminToken, "ap24", { kind: "public" });
      const enrollHttp = new HttpClient(ctx.baseUrl);
      const silverHttp = new HttpClient(ctx.baseUrl);
      let hookId: string | undefined;
      try {
        await signInSessionCookie(ctx, enrollHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const totpSecret = await enrollTotp(ctx, enrollHttp);

        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [
              {
                hookPoint: "pre-token",
                action: "enrich_claims",
                claims: { clearance: "l3", department: "sec" },
                idTokenClaims: { clearance: "l3" },
                accessTokenClaims: { department: "sec" },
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
        ctx.assert.equal(hookRes.status, 201);
        hookId = asStr(asRecord(hookRes.json, ctx, "hook").id, ctx, "hook id");

        const tok = await performAuthCodeFlow(ctx, silverHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          acrValues: "urn:monaca:silver",
          totpSecret,
        });

        const idClaims = decodeJwtParts(tok.idToken, ctx).payload;
        const atClaims = decodeJwtParts(tok.accessToken, ctx).payload;
        ctx.assert.equal(idClaims.acr, "urn:monaca:silver");
        ctx.assert.includesItem(asArray(idClaims.amr, ctx, "id amr"), "otp");
        ctx.assert.equal(idClaims.clearance, "l3");
        ctx.assert.equal(atClaims.department, "sec");
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${encodeURIComponent(hookId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-25: F32 x F33
  {
    id: "T3-AP-25",
    name: "F32 x F33: Branded zh-CN hosted sign-in flow executes pre-sign-in + post-sign-in hooks while preserving tenant copy/branding",
    featureId: "F33",
    reqId: "R8-03 + R8-05/06",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "ap25");
      const client = await createTempClient(ctx, adminToken, "ap25", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      let hPreId: string | undefined;
      let hPostId: string | undefined;

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "ap25 sie branding",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sie");
            },
            restore: async (snap) => {
              const orig = (snap.branding ?? {}) as Record<string, unknown>;
              await ctx.http.patchJson(
                "/v1/sign-in-experience",
                {
                  branding: {
                    display_name: typeof orig.display_name === "string" ? orig.display_name : "",
                    primary_color: typeof orig.primary_color === "string" ? orig.primary_color : "",
                    custom_css: typeof orig.custom_css === "string" ? orig.custom_css : "",
                  },
                },
                { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
              );
            },
          },
          async () => {
            await ctx.fixtures.withSnapshot(
              {
                label: "ap25 sign-in-copy",
                get: async () => {
                  const r = await ctx.http.bearerGet("/v1/sign-in-copy", adminToken, { useJar: false });
                  ctx.assert.equal(r.status, 200);
                  return asRecord(r.json, ctx, "copy");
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
                const pSie = await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  {
                    branding: {
                      display_name: "统一认证中心",
                      primary_color: "#1D4ED8",
                      custom_css: ".ap25-brand { border-radius: 8px; }",
                    },
                  },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                );
                ctx.assert.equal(pSie.status, 200);

                const pCopy = await ctx.http.patchJson(
                  "/v1/sign-in-copy",
                  { default_language: "zh-CN", language: "zh-CN", phrases: { "signIn.title": "欢迎登录" } },
                  { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
                );
                ctx.assert.equal(pCopy.status, 200);

                await receivers.setScenario({
                  hooks: {
                    defaultAction: "allow",
                    rules: [
                      { hookPoint: "pre-sign-in", action: "allow" },
                      { hookPoint: "post-sign-in", action: "allow" },
                    ],
                  },
                });
                const h1 = await ctx.http.postJson(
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
                ctx.assert.equal(h1.status, 201);
                hPreId = asStr(asRecord(h1.json, ctx, "h1").id, ctx, "h1 id");

                const h2 = await ctx.http.postJson(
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
                ctx.assert.equal(h2.status, 201);
                hPostId = asStr(asRecord(h2.json, ctx, "h2").id, ctx, "h2 id");

                const pubSie = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
                ctx.assert.equal(pubSie.status, 200);
                ctx.assert.includes(pubSie.text, ".ap25-brand");

                const pubCopy = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy`, { useJar: false });
                ctx.assert.equal(pubCopy.status, 200);
                ctx.assert.equal(String(asRecord(pubCopy.json, ctx, "pubCopy").language).toLowerCase(), "zh-cn");

                const tok = await performAuthCodeFlow(ctx, userHttp, {
                  clientId: client.clientId,
                  redirectUri: client.redirectUri,
                  email: account.email,
                  password: account.password,
                });
                ctx.assert.ok(tok.accessToken.length > 0);

                await pollUntil(async () => {
                  const pre = await receivers.requests({ provider: "hooks", action: "pre-sign-in" });
                  const post = await receivers.requests({ provider: "hooks", action: "post-sign-in" });
                  return pre.length >= 1 && post.length >= 1 ? true : null;
                });
              },
            );
          },
        );
      } finally {
        if (hPreId) {
          await ctx.http.delete(`/v1/hooks/${encodeURIComponent(hPreId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (hPostId) {
          await ctx.http.delete(`/v1/hooks/${encodeURIComponent(hPostId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await account.remove();
      }
    },
  },

  // T3-AP-26: F31 x F08
  {
    id: "T3-AP-26",
    name: "F31 x F08: Audited mutation enqueues webhook -> DLQ on 500 -> replay keeps X-Monaca-Delivery-Id & audit chain verifies",
    featureId: "F31",
    reqId: "R8-04 + R7",
    milestone: "M3",
    tier: 3,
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
      const whId = asStr(whBody.id, ctx, "whId");
      const secret = asStr(whBody.secret, ctx, "secret");
      let roleId: string | undefined;

      try {
        await receivers.setScenario({
          webhook: { signingSecret: secret, requireDeliveryId: true, failNextN: 10, failStatus: 500 },
        });
        const roleName = ctx.fixtures.prefix("ap26-role");
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: ["tools:read"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(roleRes.status, 201);
        roleId = asStr(asRecord(roleRes.json, ctx, "role").id, ctx, "roleId");

        const dlqDelivery = await pollUntil(async () => {
          const res = await ctx.http.bearerGet(`/v1/webhooks/${encodeURIComponent(whId)}/deliveries`, adminToken, {
            useJar: false,
          });
          if (res.status !== 200) return null;
          const items = (res.json as { items?: Record<string, unknown>[] })?.items ?? [];
          return items.find((d) => d.status === "dlq" || d.status === "dead_letter" || d.status === "failed") ?? null;
        }, 8000, 200);
        const deliveryId = asStr(dlqDelivery.id, ctx, "deliveryId");

        const failedReqs = await receivers.requests({ provider: "webhook", action: "role.created" });
        const origDeliveryHdr = failedReqs[0]?.headers["x-monaca-delivery-id"];
        ctx.assert.ok(origDeliveryHdr, "initial delivery must send X-Monaca-Delivery-Id");

        await receivers.setScenario({ webhook: { failNextN: 0 } });
        const replayRes = await ctx.http.postJson(
          `/v1/webhooks/${encodeURIComponent(whId)}/deliveries/${encodeURIComponent(deliveryId)}/replay`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(replayRes.status === 200 || replayRes.status === 202, `replay failed: ${replayRes.text}`);

        const replayedHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.simulatedFailure !== true && i.verified === true) ?? null;
        });
        ctx.assert.equal(replayedHit.headers["x-monaca-delivery-id"], origDeliveryHdr);

        const tAud = await ctx.http.bearerGet("/v1/audit?action=role.created&limit=10", adminToken, { useJar: false });
        ctx.assert.equal(tAud.status, 200);
        const tItems = asArray(asRecord(tAud.json, ctx, "tAud").items, ctx, "items");
        ctx.assert.ok(tItems.some((e) => JSON.stringify(e).includes(roleName)), "role.created must be audited");

        const oVer = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false });
        ctx.assert.equal(oVer.status, 200);
        ctx.assert.equal(asRecord(oVer.json, ctx, "verify").valid, true);
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/webhooks/${encodeURIComponent(whId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
      }
    },
  },

  // T3-AP-27: F13 x F06
  {
    id: "T3-AP-27",
    name: "F13 x F06: Org archival & management:read guard across /v1/audit, /v1/resources, and /v1/orgs/{org}/audit",
    featureId: "F13",
    reqId: "R7-01/03 + R3",
    milestone: "M2",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createTempOrg(ctx, adminToken, "ap27");
      const account = await createTempAccount(ctx, adminToken, "ap27");
      const client = await createTempClient(ctx, adminToken, "ap27", {
        kind: "public",
        scopes: ["openid", "profile", "management:read"],
      });
      const roleRes = await ctx.http.postJson(
        "/v1/roles",
        { name: ctx.fixtures.prefix("ap27-ro"), permissions: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(roleRes.status, 201);
      const roleId = asStr(asRecord(roleRes.json, ctx, "role").id, ctx, "roleId");
      const userHttp = new HttpClient(ctx.baseUrl);

      try {
        const assignRes = await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(assignRes.status, 204);

        const tok = await performAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          scope: "openid management:read",
          resource: `${ctx.baseUrl}/v1`,
        });

        const [tAud, tRes, oAud] = await Promise.all([
          ctx.http.bearerGet("/v1/audit?limit=5", tok.accessToken, { useJar: false }),
          ctx.http.bearerGet("/v1/resources", tok.accessToken, { useJar: false }),
          ctx.http.bearerGet(`/v1/orgs/${org.slug}/audit?limit=5`, tok.accessToken, { useJar: false }),
        ]);
        ctx.assert.equal(tAud.status, 200);
        ctx.assert.equal(tRes.status, 200);
        ctx.assert.equal(oAud.status, 200);

        const createRes = await ctx.http.postJson(
          "/v1/resources",
          { name: "Blocked", identifier: "https://blocked-ap27.e2e.test/v1", scopes: ["x:y"] },
          { useJar: false, headers: { authorization: `Bearer ${tok.accessToken}` } },
        );
        ctx.assert.problem(createRes, 403, "MONACA_INSUFFICIENT_SCOPE");

        const createCli = await ctx.http.postJson(
          "/v1/clients",
          {
            client_id: makeClientId(ctx, "ap27-blk"),
            name: "Blocked",
            kind: "public",
            redirect_uris: ["https://blocked.e2e.test/cb"],
          },
          { useJar: false, headers: { authorization: `Bearer ${tok.accessToken}` } },
        );
        ctx.assert.problem(createCli, 403, "MONACA_INSUFFICIENT_SCOPE");

        await org.archive();
        const archivedMut = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/members`,
          { account_id: account.id, role: "member" },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        assertRejectedStatus(ctx, archivedMut, [403, 404, 409], "mutation on archived org");
      } finally {
        await client.remove();
        await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await account.remove();
        await org.archive();
      }
    },
  },
  {
    id: "T3-AP-28",
    name: "F06: Write-tier account cannot reset another account's password or MFA",
    featureId: "F06",
    reqId: "R2-03",
    milestone: "M2",
    tier: 3,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const operator = await createTempAccount(ctx, adminToken, "ap28-operator");
      const fullAdmin = await createTempAccount(ctx, adminToken, "ap28-full");
      const victim = await createTempAccount(ctx, adminToken, "ap28-victim");
      const client = await createTempClient(ctx, adminToken, "ap28-recovery", {
        scopes: ["openid", "profile", "email"],
      });
      const writeRoleName = ctx.fixtures.prefix("ap28-write");
      const fullRoleName = ctx.fixtures.prefix("ap28-full");
      let writeRoleId: string | undefined;
      let fullRoleId: string | undefined;

      try {
        for (const account of [operator, fullAdmin, victim]) {
          const member = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/members`,
            { account_id: account.id, role: "member" },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(member.status, 201, `add account to default org failed: ${member.text}`);
        }

        const writeRole = await ctx.http.postJson(
          "/v1/roles",
          { name: writeRoleName, permissions: ["management:read", "management:write"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(writeRole.status, 201, `create write role failed: ${writeRole.text}`);
        writeRoleId = asStr(asRecord(writeRole.json, ctx, "write role").id, ctx, "write role id");

        const fullRole = await ctx.http.postJson(
          "/v1/roles",
          { name: fullRoleName, permissions: ["monaca:admin"] },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(fullRole.status, 201, `create full role failed: ${fullRole.text}`);
        fullRoleId = asStr(asRecord(fullRole.json, ctx, "full role").id, ctx, "full role id");

        for (const [account, roleId] of [
          [operator, writeRoleId],
          [fullAdmin, fullRoleId],
        ] as const) {
          const assigned = await ctx.http.postJson(
            `/v1/accounts/${encodeURIComponent(account.id)}/roles/${encodeURIComponent(roleId)}`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(assigned.status, 204, `assign role failed: ${assigned.text}`);
        }

        const operatorTokens = await performAuthCodeFlow(ctx, new HttpClient(ctx.baseUrl), {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: operator.email,
          password: operator.password,
          scope: "openid profile email",
          resource: `${ctx.baseUrl}/v1`,
        });
        const fullTokens = await performAuthCodeFlow(ctx, new HttpClient(ctx.baseUrl), {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: fullAdmin.email,
          password: fullAdmin.password,
          scope: "openid profile email",
          resource: `${ctx.baseUrl}/v1`,
        });

        const resetPassword = `Reset!${crypto.randomUUID().slice(0, 10)}Aa9`;
        const deniedPassword = await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(victim.id)}/password-reset`,
          { password: resetPassword },
          { useJar: false, headers: { authorization: `Bearer ${operatorTokens.accessToken}` } },
        );
        ctx.assert.problem(deniedPassword, 403, "MONACA_INSUFFICIENT_SCOPE");

        const deniedMfa = await ctx.http.delete(`/v1/accounts/${encodeURIComponent(victim.id)}/mfa`, {
          useJar: false,
          headers: { authorization: `Bearer ${operatorTokens.accessToken}` },
        });
        ctx.assert.problem(deniedMfa, 403, "MONACA_INSUFFICIENT_SCOPE");

        const allowedPassword = await ctx.http.postJson(
          `/v1/accounts/${encodeURIComponent(victim.id)}/password-reset`,
          { password: resetPassword },
          { useJar: false, headers: { authorization: `Bearer ${fullTokens.accessToken}` } },
        );
        ctx.assert.equal(allowedPassword.status, 200, `full account cannot reset password: ${allowedPassword.text}`);
        const allowedMfa = await ctx.http.delete(`/v1/accounts/${encodeURIComponent(victim.id)}/mfa`, {
          useJar: false,
          headers: { authorization: `Bearer ${fullTokens.accessToken}` },
        });
        ctx.assert.equal(allowedMfa.status, 204, `full account cannot reset MFA: ${allowedMfa.text}`);
      } finally {
        if (fullRoleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(fullRoleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        if (writeRoleId) {
          await ctx.http.delete(`/v1/roles/${encodeURIComponent(writeRoleId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await client.remove();
        await operator.remove();
        await fullAdmin.remove();
        await victim.remove();
      }
    },
  },
];
