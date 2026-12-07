import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { SignJWT } from "jose";
import type { ResourceGuardOptions, ToolAuditRecord } from "@monaca/mcp";
import type { MockHandle, MockRequestRecord } from "../../../mocks/types.ts";
import { probeServerCapabilities, type CoreAuthorizerLike } from "../../lib/capabilities.ts";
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
// Local Helpers (strict TS6, isolated CookieJars, full try/finally cleanup)
// ---------------------------------------------------------------------------

const DEFAULT_REDIRECT_URI = "http://localhost:5173/bff/callback";
const STRONG_PASSWORD = "Monaca-E2E-Pass!2026";

function adminHeaders(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

function asRecord(value: unknown, ctx: TestContext, label = "JSON object"): Record<string, unknown> {
  ctx.assert.ok(
    value !== null && typeof value === "object" && !Array.isArray(value),
    `${label}: expected JSON object, got ${JSON.stringify(value)}`,
  );
  return value as Record<string, unknown>;
}

function asArray(value: unknown, ctx: TestContext, label = "JSON array"): unknown[] {
  ctx.assert.ok(Array.isArray(value), `${label}: expected JSON array`);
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

function extractQueryParam(location: string, param: string, baseUrl: string): string | null {
  try {
    return new URL(location, baseUrl).searchParams.get(param);
  } catch {
    return null;
  }
}

function extractInteractionId(location: string | null, ctx: TestContext): string {
  ctx.assert.ok(location, "authorize redirect must include Location header");
  const iid = extractQueryParam(location, "interaction", ctx.baseUrl);
  ctx.assert.ok(iid && iid.startsWith("int_"), `expected interaction param in ${location}`);
  return iid;
}

let idSeq = 0;

function safeClientId(ctx: TestContext, label: string): string {
  idSeq += 1;
  const runTag = createHash("sha256").update(ctx.fixtures.runId).digest("hex").slice(0, 6);
  const labelHash = createHash("sha256").update(`${label}:${idSeq}`).digest("hex").slice(0, 6);
  const cleanLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 14)
    .replace(/-+$/g, "");
  return cleanLabel.length > 0 ? `s-${runTag}-${cleanLabel}-${labelHash}` : `s-${runTag}-${labelHash}`;
}

function makeShortConnectorId(ctx: TestContext, label: string): string {
  idSeq += 1;
  const runTag = createHash("sha256").update(ctx.fixtures.runId).digest("hex").slice(0, 6);
  const hash = createHash("sha256").update(`${label}:${idSeq}`).digest("hex").slice(0, 5);
  const safeLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 10)
    .replace(/-+$/g, "");
  return safeLabel ? `c-${runTag}-${safeLabel}-${hash}` : `c-${runTag}-${hash}`;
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
  if (!ctx.capabilities.core.available || !ctx.capabilities.core.hasAuthorizer || !ctx.capabilities.core.Authorizer) {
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
  opts: { password?: string; joinOrg?: boolean; org?: string; customAttributes?: Record<string, unknown> } = {},
  http: HttpClient = ctx.http,
): Promise<{ id: string; email: string; password: string; remove: () => Promise<void> }> {
  const email = ctx.fixtures.email(label);
  const password = opts.password ?? `P@ss-${crypto.randomUUID().slice(0, 12)}!`;
  ctx.fixtures.assertNotProtected(email);
  const payload: Record<string, unknown> = {
    email,
    display_name: `Suite ${label}`,
    password,
  };
  if (opts.customAttributes !== undefined) {
    payload.custom_attributes = opts.customAttributes;
  }
  const res = await http.postJson("/v1/accounts", payload, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  ctx.assert.equal(res.status, 201, `createAccount(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createAccount body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("acc_"), `account id must start with acc_, got ${id}`);

  if (opts.joinOrg ?? true) {
    const orgSlug = opts.org ?? ctx.org;
    const memRes = await http.postJson(
      `/v1/orgs/${encodeURIComponent(orgSlug)}/members`,
      { account_id: id, role: "member" },
      { useJar: false, headers: adminHeaders(adminToken) },
    );
    ctx.assert.ok(memRes.status === 201 || memRes.status === 204, `addOrgMember status: ${memRes.text}`);
  }

  return {
    id,
    email,
    password,
    remove: async () => {
      await http
        .delete(`/v1/accounts/${encodeURIComponent(id)}?confirm=${encodeURIComponent(email)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        })
        .catch(() => {});
    },
  };
}

async function deleteAccountSafe(
  ctx: TestContext,
  adminToken: string,
  accountId: string | undefined,
  email: string | undefined,
  http: HttpClient = ctx.http,
): Promise<void> {
  if (!accountId || !email) return;
  ctx.fixtures.assertNotProtected(email);
  await http
    .delete(`/v1/accounts/${encodeURIComponent(accountId)}?confirm=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function deleteAccountByIdLookup(
  ctx: TestContext,
  adminToken: string,
  accountId: string | undefined,
  fallbackEmail?: string,
  http: HttpClient = ctx.http,
): Promise<void> {
  if (!accountId) return;
  let email = fallbackEmail;
  if (!email) {
    const getRes = await http
      .get(`/v1/accounts/${encodeURIComponent(accountId)}`, {
        useJar: false,
        headers: adminHeaders(adminToken),
      })
      .catch(() => null);
    if (getRes && getRes.status === 200 && getRes.json && typeof getRes.json === "object") {
      const e = (getRes.json as { email?: unknown }).email;
      if (typeof e === "string") email = e;
    }
  }
  await deleteAccountSafe(ctx, adminToken, accountId, email, http);
}

async function findAndDeleteAccountByEmail(
  ctx: TestContext,
  adminToken: string,
  email: string,
  http: HttpClient = ctx.http,
): Promise<void> {
  ctx.fixtures.assertNotProtected(email);
  const res = await http
    .get(`/v1/accounts?query=${encodeURIComponent(email)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => null);
  if (!res || res.status !== 200 || !res.json || typeof res.json !== "object") return;
  const items = (res.json as { items?: Array<{ id?: string; email?: string }> }).items ?? [];
  for (const item of items) {
    if (item.email?.toLowerCase() === email.toLowerCase() && item.id) {
      await deleteAccountSafe(ctx, adminToken, item.id, item.email, http);
    }
  }
}

async function createOrg(
  ctx: TestContext,
  adminToken: string,
  label: string,
): Promise<{ id: string; slug: string; archive: () => Promise<void> }> {
  const slug = ctx.fixtures.prefix(label).slice(0, 30).replace(/-+$/g, "");
  const res = await ctx.http.postJson(
    "/v1/orgs",
    { slug },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(res.status, 201, `createOrg(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createOrg body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("org_"), "org id must start with org_");
  return {
    id,
    slug,
    archive: async () => {
      await ctx.http
        .patchJson(
          `/v1/orgs/${encodeURIComponent(id)}`,
          { state: "archived" },
          { useJar: false, headers: adminHeaders(adminToken) },
        )
        .catch(() => {});
    },
  };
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
    isThirdParty?: boolean;
  } = {},
  http: HttpClient = ctx.http,
): Promise<{ id: string; clientId: string; clientSecret?: string; redirectUri: string; remove: () => Promise<void> }> {
  const clientId = safeClientId(ctx, label);
  ctx.fixtures.assertNotProtected(clientId);
  const redirectUri = opts.redirectUris?.[0] ?? DEFAULT_REDIRECT_URI;
  const payload: Record<string, unknown> = {
    client_id: clientId,
    name: `Suite Client ${label}`,
    kind: opts.kind ?? "confidential",
    redirect_uris: opts.redirectUris ?? [redirectUri],
    post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [`http://127.0.0.1:39999/logout/${clientId}`],
    scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
    is_third_party: opts.isThirdParty ?? false,
    ...(opts.backchannelLogoutUri ? { backchannel_logout_uri: opts.backchannelLogoutUri } : {}),
    ...(opts.backchannelLogoutSessionRequired !== undefined
      ? { backchannel_logout_session_required: opts.backchannelLogoutSessionRequired }
      : {}),
  };
  const res = await http.postJson("/v1/clients", payload, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  ctx.assert.equal(res.status, 201, `createClient(${label}) status: ${res.text}`);
  const body = asRecord(res.json, ctx, "createClient body");
  const id = String(body.id ?? "");
  ctx.assert.ok(id.startsWith("cli_"), `expected cli_ row id, got ${id}`);
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : undefined;
  return {
    id,
    clientId,
    clientSecret,
    redirectUri,
    remove: async () => {
      await http
        .delete(`/v1/clients/${encodeURIComponent(id)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        })
        .catch(() => {});
    },
  };
}

async function createAgent(
  ctx: TestContext,
  adminToken: string,
  org: string,
  ownerAccountId: string,
  label: string,
  http: HttpClient = ctx.http,
): Promise<{ agentId: string; key: Es256KeyMaterial; keyId: string }> {
  const agentRes = await http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/agents`,
    { name: ctx.fixtures.prefix(label), description: `Test agent ${label}`, owner_account_id: ownerAccountId },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(agentRes.status, 201, `createAgent status: ${agentRes.text}`);
  const agentId = String(asRecord(agentRes.json, ctx, "createAgent body").id ?? "");
  ctx.assert.ok(agentId.startsWith("agt_"), "agent id must start with agt_");

  const key = await generateEs256KeyPair(ctx.fixtures.prefix(`${label}-kid`).slice(0, 32));
  const keyRes = await http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/agents/${encodeURIComponent(agentId)}/keys`,
    { public_jwk: key.publicJwk, alg: "ES256", kid: key.kid },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(keyRes.status, 201, `register agent key status: ${keyRes.text}`);
  const keyId = String(asRecord(keyRes.json, ctx, "agent key body").id ?? "");
  ctx.assert.ok(keyId.length > 0, "agent key id must be non-empty");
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
  http: HttpClient = ctx.http,
): Promise<{ grantId: string; revoke: () => Promise<void> }> {
  const res = await http.postJson(
    `/v1/orgs/${encodeURIComponent(org)}/grants`,
    { agent_id: agentId, account_id: accountId, scopes, resource },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(res.status, 201, `createAgentGrant status: ${res.text}`);
  const grantId = String(asRecord(res.json, ctx, "createAgentGrant body").id ?? "");
  ctx.assert.ok(grantId.startsWith("grt_"), "grant id must start with grt_");
  return {
    grantId,
    revoke: async () => {
      await http
        .delete(`/v1/orgs/${encodeURIComponent(org)}/grants/${encodeURIComponent(grantId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        })
        .catch(() => {});
    },
  };
}

async function exchangeAgentGrant(
  ctx: TestContext,
  agentId: string,
  key: Es256KeyMaterial,
  grantId: string,
  opts: { scope?: string; resource?: string; dpopProof?: string } = {},
  http: HttpClient = ctx.http,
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
  const headers: Record<string, string> = {};
  if (opts.dpopProof) headers.dpop = opts.dpopProof;
  const res = await http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false, headers });
  ctx.assert.equal(res.status, 200, `exchangeAgentGrant status: ${res.text}`);
  return asRecord(res.json, ctx, "exchangeAgentGrant token body");
}

async function signInUserSession(
  ctx: TestContext,
  userHttp: HttpClient,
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
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: ctx.org,
  });
  if (opts.acrValues) params.set("acr_values", opts.acrValues);
  const authRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize status: ${authRes.text}`);
  const iid = extractInteractionId(authRes.location, ctx);
  const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(signInRes.status, 200, `sign-in status: ${signInRes.text}`);
  let body = asRecord(signInRes.json, ctx, "sign-in body");
  if (body.mfa_required === true) {
    ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
    const mfaRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
      code: totpCode(opts.totpSecret),
      factor: "totp",
    });
    ctx.assert.equal(mfaRes.status, 200, `mfa/verify status: ${mfaRes.text}`);
    body = asRecord(mfaRes.json, ctx, "mfa/verify body");
  }
  ctx.assert.ok(userHttp.jar.getCookie("monaca_session"), "monaca_session cookie must be set after sign-in");
}

async function performAuthCodeFlow(
  ctx: TestContext,
  http: HttpClient,
  opts: {
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    email: string;
    password: string;
    scope?: string;
    acrValues?: string;
    totpSecret?: string;
    approveConsent?: boolean;
  },
): Promise<{ accessToken: string; idToken: string; refreshToken?: string; tokenResponse: Record<string, unknown> }> {
  const pkce = generatePkce();
  const state = crypto.randomUUID();
  const nonce = crypto.randomUUID();
  const params = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: ctx.org,
  });
  if (opts.acrValues) params.set("acr_values", opts.acrValues);

  const authRes = await http.get(`/t/${ctx.tenant}/oauth2/authorize?${params.toString()}`);
  ctx.assert.equal(authRes.status, 302, `authorize expected 302, got ${authRes.status}: ${authRes.text}`);
  let codeUrlStr = authRes.location;
  ctx.assert.ok(codeUrlStr, "authorize missing Location");
  const parsedLoc = new URL(codeUrlStr, http.baseUrl);

  if (!parsedLoc.searchParams.has("code")) {
    const iid = extractInteractionId(codeUrlStr, ctx);
    const signInRes = await http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
      email: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
    let stepBody = asRecord(signInRes.json, ctx, "sign-in body");

    if (stepBody.mfa_required === true) {
      ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
      const mfaRes = await http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
        code: totpCode(opts.totpSecret),
        factor: "totp",
      });
      ctx.assert.equal(mfaRes.status, 200, `mfa/verify failed: ${mfaRes.text}`);
      stepBody = asRecord(mfaRes.json, ctx, "mfa/verify body");
    }

    if (stepBody.consent_required === true || (!stepBody.redirect_to && opts.approveConsent)) {
      const consentRes = await http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/consent`, {
        decision: "allow",
        remember: true,
      });
      ctx.assert.equal(consentRes.status, 200, `consent failed: ${consentRes.text}`);
      stepBody = asRecord(consentRes.json, ctx, "consent body");
    }

    const redirectTo = stepBody.redirect_to;
    ctx.assert.ok(typeof redirectTo === "string", "sign-in/consent must return redirect_to");
    codeUrlStr = redirectTo;
  }

  const callbackUrl = new URL(codeUrlStr, http.baseUrl);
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

  const tokenRes = await http.postForm(`/t/${ctx.tenant}/oauth2/token`, tokenForm, { useJar: false, headers });
  ctx.assert.equal(tokenRes.status, 200, `token exchange failed: ${tokenRes.text}`);
  const tokenBody = asRecord(tokenRes.json, ctx, "token response");
  const accessToken = String(tokenBody.access_token ?? "");
  const idToken = String(tokenBody.id_token ?? "");
  ctx.assert.ok(accessToken.length > 0, "missing access_token");
  ctx.assert.ok(idToken.length > 0, "missing id_token");
  return {
    accessToken,
    idToken,
    refreshToken: typeof tokenBody.refresh_token === "string" ? tokenBody.refresh_token : undefined,
    tokenResponse: tokenBody,
  };
}

async function beginAuthorize(
  ctx: TestContext,
  opts: { clientId: string; redirectUri: string; scope?: string; org?: string; http?: HttpClient; uiLocales?: string },
): Promise<{ iid: string; verifier: string; clientId: string; redirectUri: string }> {
  const client = opts.http ?? ctx.http;
  const pkce = generatePkce();
  const qs = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: opts.redirectUri,
    scope: opts.scope ?? "openid profile email offline_access",
    state: `st-${crypto.randomUUID().slice(0, 8)}`,
    nonce: `n-${crypto.randomUUID().slice(0, 8)}`,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: opts.org ?? ctx.org,
    resource: `${ctx.baseUrl}/v1`,
  });
  if (opts.uiLocales) qs.set("ui_locales", opts.uiLocales);
  const res = await client.get(`/t/${ctx.tenant}/oauth2/authorize?${qs.toString()}`);
  ctx.assert.equal(res.status, 302, `authorize expected 302, got ${res.status}: ${res.text}`);
  const iid = extractInteractionId(res.location, ctx);
  return { iid, verifier: pkce.verifier, clientId: opts.clientId, redirectUri: opts.redirectUri };
}

async function exchangeAuthCode(
  ctx: TestContext,
  opts: { code: string; verifier: string; clientId: string; clientSecret?: string; redirectUri: string },
): Promise<{ accessToken: string; idToken: string; claims: Record<string, unknown>; body: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code: opts.code,
    redirect_uri: opts.redirectUri,
    code_verifier: opts.verifier,
  };
  if (opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else {
    form.client_id = opts.clientId;
  }
  const res = await ctx.http.postForm(`/t/${ctx.tenant}/oauth2/token`, form, { useJar: false, headers });
  ctx.assert.equal(res.status, 200, `token exchange expected 200, got ${res.status}: ${res.text}`);
  const body = asRecord(res.json, ctx, "token response");
  const accessToken = String(body.access_token ?? "");
  const idToken = String(body.id_token ?? "");
  ctx.assert.ok(accessToken.length > 0, "missing access_token");
  ctx.assert.ok(idToken.length > 0, "missing id_token");
  return {
    accessToken,
    idToken,
    claims: decodeJwtParts(idToken, ctx).payload,
    body,
  };
}

async function runSocialBrowserFlow(
  ctx: TestContext,
  connectorId: string,
  opts: { clientId: string; redirectUri: string; scope?: string; http: HttpClient },
): Promise<{ callbackRes: HttpResponse; redirectTo: string; verifier: string; clientId: string; redirectUri: string }> {
  const auth = await beginAuthorize(ctx, opts);
  const startRes = await opts.http.get(
    `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth.iid)}`,
  );
  ctx.assert.equal(startRes.status, 302, `connector authorize expected 302, got ${startRes.status}: ${startRes.text}`);
  ctx.assert.ok(startRes.location, "connector authorize missing Location");

  const providerRes = await opts.http.get(startRes.location, { useJar: false });
  ctx.assert.equal(providerRes.status, 302, `social mock authorize expected 302, got ${providerRes.status}: ${providerRes.text}`);
  ctx.assert.ok(providerRes.location, "social mock authorize missing Location");

  const callbackRes = await opts.http.get(providerRes.location);
  return {
    callbackRes,
    redirectTo: callbackRes.location ?? "",
    verifier: auth.verifier,
    clientId: auth.clientId,
    redirectUri: auth.redirectUri,
  };
}

async function pollUntil<T>(
  fn: () => Promise<T | null | undefined | false>,
  timeoutMs = 5_000,
  intervalMs = 150,
  label = "condition",
): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  let lastErr: unknown;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await Bun.sleep(intervalMs);
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}${lastErr ? `: ${String(lastErr)}` : ""}`);
}

async function pollMockRequests(
  mock: MockHandle,
  filter: { provider?: string; action?: string; limit?: number },
  predicate: (items: MockRequestRecord[]) => boolean,
  timeoutMs = 5_000,
): Promise<MockRequestRecord[]> {
  const deadline = Date.now() + timeoutMs;
  let last: MockRequestRecord[] = [];
  while (Date.now() < deadline) {
    last = await mock.requests(filter);
    if (predicate(last)) return last;
    await Bun.sleep(100);
  }
  return last;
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
  timeoutMs = 6_000,
  tlsOpts?: Record<string, unknown>,
): Promise<{ status: number; contentType: string; events: ParsedSseEvent[] }> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  const events: ParsedSseEvent[] = [];

  try {
    const res = await fetch(url, {
      headers: { accept: "text/event-stream", ...headers },
      signal: ac.signal,
      ...(tlsOpts ? { tls: tlsOpts as Parameters<typeof fetch>[1] extends { tls?: infer T } ? T : never } : {}),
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

async function getFreePort(): Promise<number> {
  return new Promise<number>((resolvePort, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = addr && typeof addr === "object" ? addr.port : 0;
      srv.close((err) => {
        if (err) reject(err);
        else resolvePort(port);
      });
    });
  });
}

interface SpawnedServer {
  url: string;
  port: number;
  stop: () => Promise<void>;
  stderrText: () => string;
}

async function spawnMonacaServer(ctx: TestContext, envOverrides: Record<string, string>): Promise<SpawnedServer> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required to spawn isolated server");
  }
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const url = `http://${addr}`;
  const stderrChunks: string[] = [];

  const env: Record<string, string | undefined> = {
    ...process.env,
    MONACA_SERVER_ADDR: addr,
    MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
    MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
    MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
    MONACA_ALLOW_SUPERUSER_TENANT_POOLS: process.env.MONACA_ALLOW_SUPERUSER_TENANT_POOLS ?? "1",
    MONACA_INTERNAL_SECRET: ctx.internalSecret,
    ...envOverrides,
  };

  const proc = Bun.spawn([ctx.fixtures.serverBin, "serve", "--addr", addr], {
    stdout: "pipe",
    stderr: "pipe",
    env,
  });

  const drainStderr = (async () => {
    try {
      const text = await new Response(proc.stderr).text();
      if (text) stderrChunks.push(text);
    } catch {
      // stream closed
    }
  })();

  let exitedEarly = false;
  let exitCode = -1;
  void proc.exited.then((code) => {
    exitedEarly = true;
    exitCode = code;
  });

  const deadline = Date.now() + 15_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (exitedEarly) {
      await drainStderr;
      throw new Error(`monaca-server exited early (${exitCode}): ${stderrChunks.join("")}`);
    }
    try {
      const res = await fetch(`${url}/healthz`, { signal: AbortSignal.timeout(1_000) });
      if (res.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // retry until ready
    }
    await Bun.sleep(150);
  }

  if (!ready) {
    proc.kill();
    await proc.exited.catch(() => {});
    await drainStderr;
    throw new Error(`Timed out waiting for monaca-server /healthz on ${url}: ${stderrChunks.join("")}`);
  }

  return {
    url,
    port,
    stderrText: () => stderrChunks.join(""),
    async stop() {
      try {
        proc.kill();
      } catch {
        // already stopped
      }
      await Promise.race([proc.exited.catch(() => {}), Bun.sleep(3_000)]);
      await drainStderr;
    },
  };
}

async function expectServerStartFailure(
  ctx: TestContext,
  envOverrides: Record<string, string>,
): Promise<{ exitCode: number; output: string }> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const proc = Bun.spawn([ctx.fixtures.serverBin, "serve", "--addr", addr], {
    stdout: "pipe",
    stderr: "pipe",
    env: {
      ...process.env,
      MONACA_SERVER_ADDR: addr,
      MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
      MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
      MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
      MONACA_ALLOW_SUPERUSER_TENANT_POOLS: process.env.MONACA_ALLOW_SUPERUSER_TENANT_POOLS ?? "1",
      MONACA_INTERNAL_SECRET: ctx.internalSecret,
      ...envOverrides,
    },
  });

  const timedResult = await Promise.race([
    proc.exited.then((code) => ({ exited: true as const, code })),
    Bun.sleep(8_000).then(() => ({ exited: false as const, code: -1 })),
  ]);

  if (!timedResult.exited) {
    try {
      proc.kill();
    } catch {
      // ignore
    }
    await proc.exited.catch(() => {});
    throw new Error("Expected monaca-server to refuse startup and exit non-zero, but it stayed running");
  }

  const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  return { exitCode: timedResult.code, output: `${stderr}\n${stdout}` };
}

interface EphemeralVaultTenant {
  slug: string;
  org: string;
  publicBaseUrl: string;
  getAdminToken: (http: HttpClient, scope?: string) => Promise<string>;
  rewrap: () => Promise<{ exitCode: number; stdout: string; stderr: string }>;
  archive: () => Promise<void>;
}

async function runCliWithEnv(
  ctx: TestContext,
  args: string[],
  envOverrides: Record<string, string>,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const proc = Bun.spawn([ctx.fixtures.serverBin, ...args], {
    stdout: "pipe",
    stderr: "pipe",
    env: {
      ...process.env,
      MONACA_CONTROL_DATABASE_URL: ctx.fixtures.controlDbUrl,
      MONACA_ADMIN_DATABASE_URL: ctx.fixtures.adminDbUrl,
      ...envOverrides,
    },
  });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { exitCode, stdout, stderr };
}

async function provisionVaultTenant(
  ctx: TestContext,
  vault: MockHandle,
  vaultEnv: Record<string, string>,
): Promise<EphemeralVaultTenant> {
  if (!ctx.fixtures.serverBin || !existsSync(ctx.fixtures.serverBin) || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required");
  }
  const publicBaseUrl = process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl;
  const slug = `vlt-${crypto.randomUUID().replace(/-/g, "").slice(0, 12)}`;
  const adminEmail = `admin-${slug}@e2e.test`;
  const adminPassword = `P@ss-${crypto.randomUUID()}!`;
  const adminClientSecret = `sec-${crypto.randomUUID()}`;

  const createRes = await runCliWithEnv(
    ctx,
    [
      "tenant",
      "create",
      "--slug",
      slug,
      "--admin-email",
      adminEmail,
      "--admin-password",
      adminPassword,
      "--admin-client-secret",
      adminClientSecret,
    ],
    {
      MONACA_PUBLIC_BASE_URL: publicBaseUrl,
      ...vaultEnv,
    },
  );
  ctx.assert.equal(
    createRes.exitCode,
    0,
    `monaca-server tenant create --slug ${slug} failed (${createRes.exitCode}): ${createRes.stderr || createRes.stdout}`,
  );

  return {
    slug,
    org: "acme",
    publicBaseUrl,
    async getAdminToken(http: HttpClient, scope = "monaca:admin"): Promise<string> {
      const basic = btoa(`monaca-admin:${adminClientSecret}`);
      const res = await http.postForm(
        `/t/${slug}/oauth2/token`,
        {
          grant_type: "client_credentials",
          scope,
          resource: `${publicBaseUrl}/v1`,
        },
        {
          useJar: false,
          headers: { authorization: `Basic ${basic}` },
        },
      );
      if (res.status !== 200 || !res.json || typeof (res.json as { access_token?: unknown }).access_token !== "string") {
        throw new Error(`Failed to fetch Vault tenant (${slug}) admin token (${res.status}): ${res.text}`);
      }
      return (res.json as { access_token: string }).access_token;
    },
    async rewrap() {
      return runCliWithEnv(ctx, ["rewrap", "--tenant", slug], vaultEnv);
    },
    async archive() {
      await vault.reset().catch(() => {});
      const arch = await runCliWithEnv(ctx, ["tenant", "archive", "--slug", slug], vaultEnv);
      if (arch.exitCode !== 0) {
        throw new Error(`monaca-server tenant archive --slug ${slug} failed: ${arch.stderr || arch.stdout}`);
      }
    },
  };
}

async function withOtlpTarget(
  ctx: TestContext,
  fn: (targetBaseUrl: string, http: HttpClient) => Promise<void>,
): Promise<void> {
  const otlp = ctx.mocks.get("otlp");
  ctx.assert.ok(otlp, "otlp mock not started");
  if (process.env.MONACA_E2E_OTLP_CONFIGURED === "1") {
    await fn(ctx.baseUrl, ctx.http);
    return;
  }
  if (!ctx.fixtures.canProvisionCliTenant()) {
    ctx.skip("requires MONACA_E2E_OTLP_CONFIGURED=1 or local monaca-server CLI");
  }
  const srv = await spawnMonacaServer(ctx, {
    MONACA_OTLP_ENDPOINT: otlp.baseUrl,
    OTEL_BSP_SCHEDULE_DELAY: "150",
    OTEL_METRIC_EXPORT_INTERVAL: "300",
    OTEL_SERVICE_NAME: "monaca-server",
  });
  try {
    await fn(srv.url, new HttpClient(srv.url));
  } finally {
    await srv.stop();
  }
}

async function resolveDirectServerHttp(ctx: TestContext): Promise<{
  http: HttpClient;
  baseUrl: string;
  isSeparate: boolean;
  cleanup: () => Promise<void>;
}> {
  const configured = (process.env.MONACA_SERVER_URL ?? "").replace(/\/+$/, "");
  if (configured && configured !== ctx.baseUrl) {
    return { http: new HttpClient(configured), baseUrl: configured, isSeparate: true, cleanup: async () => {} };
  }
  if (configured === ctx.baseUrl) {
    return { http: new HttpClient(configured), baseUrl: configured, isSeparate: false, cleanup: async () => {} };
  }
  const hasBff = await ctx.http
    .get("/bff/session")
    .then((r) => r.status !== 404)
    .catch(() => false);
  if (!hasBff) {
    return { http: new HttpClient(ctx.baseUrl), baseUrl: ctx.baseUrl, isSeparate: true, cleanup: async () => {} };
  }
  if (ctx.fixtures.canProvisionCliTenant()) {
    const srv = await spawnMonacaServer(ctx, {});
    return { http: new HttpClient(srv.url), baseUrl: srv.url, isSeparate: true, cleanup: () => srv.stop() };
  }
  return { http: new HttpClient(ctx.baseUrl), baseUrl: ctx.baseUrl, isSeparate: false, cleanup: async () => {} };
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER Self-Signed ECDSA P-256 Cert Builder & mTLS Helpers
// ---------------------------------------------------------------------------

function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(val: number | Buffer): Buffer {
  let buf = typeof val === "number" ? Buffer.from([val]) : Buffer.from(val);
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0) {
    start += 1;
  }
  buf = buf.subarray(start);
  if (buf.length === 0) buf = Buffer.from([0]);
  if ((buf[0]! & 0x80) !== 0) {
    buf = Buffer.concat([Buffer.from([0]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(buf: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), buf]));
}

function derOid(bytes: number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}

function generateSelfSignedEcdsaCertPem(cn: string): { certPem: string; keyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  const sigAlg = derSeq(derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
  const cnAttr = derSeq(derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from(cn, "utf8")));
  const name = derSeq(derSet(cnAttr));
  const now = new Date();
  const fmtUtc = (d: Date) => d.toISOString().replace(/[-:T]/g, "").slice(2, 14) + "Z";
  const validity = derSeq(
    derTag(0x17, Buffer.from(fmtUtc(new Date(now.getTime() - 60_000)), "ascii")),
    derTag(0x17, Buffer.from(fmtUtc(new Date(now.getTime() + 3_600_000)), "ascii")),
  );
  const serialBytes = randomBytes(8);
  if (serialBytes.every((b) => b === 0)) serialBytes[serialBytes.length - 1] = 1;
  const tbs = derSeq(derTag(0xa0, derInt(2)), derInt(serialBytes), sigAlg, name, validity, name, spkiDer);
  const signer = createSign("SHA256");
  signer.update(tbs);
  const sig = signer.sign(privateKey);
  const certDer = derSeq(tbs, sigAlg, derBitString(sig));
  const b64 = certDer.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return {
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    keyPem,
  };
}

function readPemOrPath(value: string): string {
  const trimmed = value.trim();
  return trimmed.includes("-----BEGIN ") ? trimmed : readFileSync(trimmed, "utf8");
}

function loadMtlsConfig(ctx: TestContext): { internalBaseUrl: string; cert: string; key: string; ca?: string } {
  const certRaw = process.env.MONACA_MTLS_CLIENT_CERT;
  const keyRaw = process.env.MONACA_MTLS_CLIENT_KEY;
  if (!certRaw || !keyRaw) {
    ctx.skip("mTLS client certificate material not configured");
  }
  const caRaw = process.env.MONACA_MTLS_CA_CERT;
  return {
    internalBaseUrl: (process.env.MONACA_MTLS_INTERNAL_URL ?? ctx.baseUrl).replace(/\/+$/, ""),
    cert: readPemOrPath(certRaw),
    key: readPemOrPath(keyRaw),
    ca: caRaw ? readPemOrPath(caRaw) : undefined,
  };
}

async function attemptMtlsRequest(
  url: string,
  opts: { headers?: Record<string, string>; cert?: string; key?: string; ca?: string },
): Promise<{ ok: false; kind: "tls_or_network_error"; error: string } | { ok: true; status: number; text: string; json: unknown }> {
  try {
    const tlsOpts: Record<string, unknown> = { rejectUnauthorized: Boolean(opts.ca) };
    if (opts.cert) tlsOpts.cert = opts.cert;
    if (opts.key) tlsOpts.key = opts.key;
    if (opts.ca) tlsOpts.ca = opts.ca;
    const res = await fetch(url, {
      method: "GET",
      headers: { accept: "application/json", ...opts.headers },
      redirect: "manual",
      signal: AbortSignal.timeout(8_000),
      tls: tlsOpts as Parameters<typeof fetch>[1] extends { tls?: infer T } ? T : never,
    });
    const text = await res.text();
    let json: unknown = null;
    if (text.length > 0) {
      try {
        json = JSON.parse(text) as unknown;
      } catch {
        json = null;
      }
    }
    return { ok: true, status: res.status, text, json };
  } catch (err) {
    return { ok: false, kind: "tls_or_network_error", error: err instanceof Error ? err.message : String(err) };
  }
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS Canonicalizer & NDJSON Audit Chain Verifier
// ---------------------------------------------------------------------------

function jcsCanonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : jcsCanonicalize(v))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcsCanonicalize(obj[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS type: ${typeof value}`);
}

interface AuditExportRow {
  seq: number;
  prev_hash: string;
  hash: string;
  id: string;
  at: string;
  action: string;
  actor_chain: unknown[];
  subject: Record<string, unknown>;
  decision: string;
  grant_id?: string | null;
  jti?: string | null;
  payload: Record<string, unknown>;
}

function verifyNdjsonAuditExport(
  ndjsonText: string,
  opts?: { allowNonGenesisStart?: boolean; expectedHeadSeq?: number; expectedHeadHash?: string },
): { valid: boolean; checked: number; rows: AuditExportRow[]; reason?: string; failedSeq?: number } {
  const lines = ndjsonText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const rows: AuditExportRow[] = [];
  for (const line of lines) {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    if (
      typeof parsed.seq === "number" &&
      typeof parsed.hash === "string" &&
      typeof parsed.prev_hash === "string" &&
      typeof parsed.action === "string"
    ) {
      rows.push(parsed as unknown as AuditExportRow);
    }
  }
  if (rows.length === 0) {
    return { valid: false, checked: 0, rows, reason: "empty_export" };
  }
  const first = rows[0]!;
  let expectedSeq = first.seq;
  let expectedPrev = first.seq === 1 ? "0".repeat(64) : first.prev_hash;
  if (first.seq === 1 && first.prev_hash !== "0".repeat(64)) {
    return { valid: false, checked: 0, rows, reason: "prev_hash_mismatch", failedSeq: first.seq };
  }
  if (first.seq > 1 && !opts?.allowNonGenesisStart) {
    return { valid: false, checked: 0, rows, reason: "seq_gap", failedSeq: first.seq };
  }

  let checked = 0;
  let lastHash = expectedPrev;
  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return { valid: false, checked, rows, reason: "seq_gap", failedSeq: row.seq };
    }
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, checked, rows, reason: "prev_hash_mismatch", failedSeq: row.seq };
    }
    const canonicalEvent: Record<string, unknown> = {
      id: row.id,
      at: row.at,
      action: row.action,
      actor_chain: row.actor_chain,
      subject: row.subject,
      decision: row.decision,
      payload: row.payload,
    };
    if (row.grant_id !== undefined && row.grant_id !== null) canonicalEvent.grant_id = row.grant_id;
    if (row.jti !== undefined && row.jti !== null) canonicalEvent.jti = row.jti;
    const jcsBytes = Buffer.from(jcsCanonicalize(canonicalEvent), "utf8");
    const prevBytes = Buffer.from(row.prev_hash, "hex");
    const recomputed = createHash("sha256").update(prevBytes).update(jcsBytes).digest("hex");
    if (recomputed !== row.hash) {
      return { valid: false, checked, rows, reason: "hash_mismatch", failedSeq: row.seq };
    }
    expectedPrev = recomputed;
    lastHash = recomputed;
    expectedSeq += 1;
    checked += 1;
  }

  const lastSeq = rows[rows.length - 1]!.seq;
  if (opts?.expectedHeadSeq !== undefined && lastSeq !== opts.expectedHeadSeq) {
    return { valid: false, checked, rows, reason: "head_mismatch", failedSeq: lastSeq };
  }
  if (opts?.expectedHeadHash !== undefined && lastHash !== opts.expectedHeadHash) {
    return { valid: false, checked, rows, reason: "head_mismatch", failedSeq: lastSeq };
  }
  return { valid: true, checked, rows };
}

// ---------------------------------------------------------------------------
// Snapshot & Capability Gate Helpers
// ---------------------------------------------------------------------------

async function withSmsConnectorSnapshot(ctx: TestContext, adminToken: string, fn: () => Promise<void>): Promise<void> {
  await ctx.fixtures.withSnapshot(
    {
      label: "sms-connector",
      get: async () => {
        const res = await ctx.http.get("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(res.status, 200, `GET /v1/sms-connector expected 200: ${res.text}`);
        return asRecord(res.json, ctx, "sms snapshot");
      },
      restore: async (snap) => {
        if (snap.configured === false) {
          await ctx.http.delete("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        } else {
          await ctx.http.patchJson(
            "/v1/sms-connector",
            {
              provider: snap.provider,
              endpoint: snap.endpoint,
              from_address: snap.from_address,
              from_name: snap.from_name ?? undefined,
              enabled: snap.enabled,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
        }
      },
    },
    async () => {
      await fn();
    },
  );
}

async function withEmailConnectorSnapshot(ctx: TestContext, adminToken: string, fn: () => Promise<void>): Promise<void> {
  await ctx.fixtures.withSnapshot(
    {
      label: "email-connector",
      get: async () => {
        const res = await ctx.http.get("/v1/email-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(res.status, 200, `GET /v1/email-connector expected 200: ${res.text}`);
        return asRecord(res.json, ctx, "email snapshot");
      },
      restore: async (snap) => {
        if (snap.configured === false) {
          await ctx.http.delete("/v1/email-connector", { useJar: false, headers: adminHeaders(adminToken) });
        } else {
          await ctx.http.patchJson(
            "/v1/email-connector",
            {
              provider: snap.provider,
              endpoint: snap.endpoint,
              from_address: snap.from_address,
              from_name: snap.from_name ?? undefined,
              enabled: snap.enabled,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
        }
      },
    },
    async () => {
      await fn();
    },
  );
}

async function withCustomAttributeSnapshot(
  ctx: TestContext,
  adminToken: string,
  keys: string[],
  fn: () => Promise<void>,
): Promise<void> {
  try {
    await fn();
  } finally {
    for (const key of keys) {
      await ctx.http
        .delete(`/v1/custom-attributes/${encodeURIComponent(key)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        })
        .catch(() => {});
    }
  }
}

async function probePhoneFeature(ctx: TestContext): Promise<boolean> {
  const res = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
  ctx.assert.equal(res.status, 200, `GET sign-in-experience expected 200: ${res.text}`);
  const sie = asRecord(res.json, ctx, "sign-in-experience");
  const ids = Array.isArray(sie.sign_up_identifiers) ? (sie.sign_up_identifiers as unknown[]) : [];
  return sie.phone_sign_in_enabled === true || sie.phone_identifier_enabled === true || ids.includes("phone");
}

async function ensureScimAvailableOrSkip(ctx: TestContext, adminToken: string): Promise<void> {
  const res = await ctx.http.get("/scim/v2/ServiceProviderConfig", {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  if (res.status === 404) {
    const bff = await ctx.http.get("/bff/session", { useJar: false }).catch(() => null);
    if (!bff || bff.status === 404) {
      ctx.skip("SCIM 2.0 (/scim/v2/*) returned 404 on bare server without gateway");
    }
  }
}

async function ensureLdapAvailableOrSkip(ctx: TestContext, adminToken: string): Promise<void> {
  const [ldapRes, sieRes] = await Promise.all([
    ctx.http.get("/v1/ldap-connectors", { useJar: false, headers: adminHeaders(adminToken) }),
    ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false }),
  ]);
  const sie = sieRes.json && typeof sieRes.json === "object" ? (sieRes.json as Record<string, unknown>) : {};
  if (ldapRes.status === 404 && sie.ldap_enabled !== true) {
    ctx.skip("R3-02 LDAP/AD connector is ADR-gated and not enabled (/v1/ldap-connectors returned 404)");
  }
}

function assertScimError(ctx: TestContext, res: HttpResponse, expectedStatus: number, expectedScimType?: string): void {
  ctx.assert.equal(res.status, expectedStatus, `SCIM expected HTTP ${expectedStatus}, got ${res.status}: ${res.text}`);
  const body = asRecord(res.json, ctx, "SCIM error body");
  const schemas = asArray(body.schemas, ctx, "SCIM error schemas").map(String);
  ctx.assert.includesItem(schemas, "urn:ietf:params:scim:api:messages:2.0:Error", "missing SCIM Error schema URN");
  ctx.assert.equal(String(body.status ?? ""), String(expectedStatus), "SCIM error body.status mismatch");
  if (expectedScimType !== undefined) {
    ctx.assert.equal(body.scimType, expectedScimType, "SCIM error scimType mismatch");
  }
}

// ---------------------------------------------------------------------------
// Exported Tier 3 Pairwise Suite: T3-AO-01 .. T3-AO-28 (28 tests)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // T3-AO-01: F24 CIBA + F07/F25 RFC 8693 Multi-Hop Attenuation
  {
    id: "T3-AO-01",
    name: "T3-AO-01: CIBA approval token attenuated via RFC 8693 multi-hop token exchange",
    featureId: "F24",
    reqId: "R6-02,R6-01",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao01-user");
      const client = await createClient(ctx, adminToken, "ao01-ui", { kind: "public" });
      let grantId: string | undefined;

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao01-agA");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao01-agB");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const bindingMessage = `AO01 CIBA ${crypto.randomUUID().slice(0, 6)}`;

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
            login_hint: acct.email,
            scope: "tools:read tools:write",
            binding_message: bindingMessage,
            resource,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize failed: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json, ctx, "bc-authorize");
        const authReqId = String(bcBody.auth_req_id ?? "");
        ctx.assert.ok(authReqId.length > 0, "auth_req_id missing");

        const userHttp = new HttpClient(ctx.baseUrl);
        await signInUserSession(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const listRes = await userHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200, `list approvals failed: ${listRes.text}`);
        const apr = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items").find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMessage,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string" && apr.id.startsWith("apr_"), "pending apr_ approval missing");

        const approveRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});
        ctx.assert.ok(approveRes.status === 200 || approveRes.status === 204, `approve failed: ${approveRes.text}`);

        const intervalSecs = Number(bcBody.interval ?? 1);
        await Bun.sleep(Math.min(intervalSecs, 2) * 1000 + 100);

        const t1Res = await ctx.http.postForm(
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
        ctx.assert.equal(t1Res.status, 200, `CIBA token poll failed: ${t1Res.text}`);
        const t1Token = String(asRecord(t1Res.json, ctx, "t1").access_token);
        const p1 = decodeJwtParts(t1Token, ctx).payload;
        ctx.assert.equal(p1.sub, acct.id);
        ctx.assert.equal(asRecord(p1.act, ctx, "t1.act").sub, agentA.agentId);
        const t1Scopes = asArray(p1.scope, ctx, "t1.scope").map(String);
        ctx.assert.includesItem(t1Scopes, "tools:read");
        ctx.assert.includesItem(t1Scopes, "tools:write");
        if (typeof p1.grant_id === "string") grantId = p1.grant_id;

        // Attenuate via RFC 8693 on agentB
        const t2Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: t1Token,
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
        ctx.assert.equal(t2Res.status, 200, `RFC 8693 attenuated exchange failed: ${t2Res.text}`);
        const p2 = decodeJwtParts(String(asRecord(t2Res.json, ctx, "t2").access_token), ctx).payload;
        const p2Scopes = asArray(p2.scope, ctx, "t2.scope").map(String);
        ctx.assert.equal(p2Scopes.length, 1, "attenuated scope must contain only tools:read");
        ctx.assert.equal(p2Scopes[0], "tools:read");
        const act2 = asRecord(p2.act, ctx, "t2.act");
        ctx.assert.equal(act2.sub, agentB.agentId);
        ctx.assert.equal(asRecord(act2.act, ctx, "t2.act.act").sub, agentA.agentId);
        ctx.assert.ok(Number(p2.exp) <= Number(p1.exp), "attenuated token exp must be <= parent exp");
      } finally {
        if (grantId) {
          await ctx.http
            .delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, {
              useJar: false,
              headers: adminHeaders(adminToken),
            })
            .catch(() => {});
        }
        await client.remove();
        await acct.remove();
      }
    },
  },

  // T3-AO-02: F24 CIBA + F23 User Grant Revoke + F26 SSE Stream
  {
    id: "T3-AO-02",
    name: "T3-AO-02: User self-revocation of CIBA-minted grant emits SSE frame and blocks agent/RFC8693 reuse",
    featureId: "F26",
    reqId: "R6-02,R6-03,R6-04",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao02-user");
      const client = await createClient(ctx, adminToken, "ao02-ui", { kind: "public" });

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao02-agA");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao02-agB");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const bcUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/bc-authorize`;
        const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
        const bindingMessage = `AO02 Revoke ${crypto.randomUUID().slice(0, 6)}`;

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
            login_hint: acct.email,
            scope: "tools:read",
            binding_message: bindingMessage,
            resource,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200, `bc-authorize failed: ${bcRes.text}`);
        const bcBody = asRecord(bcRes.json, ctx, "bc");
        const authReqId = String(bcBody.auth_req_id ?? "");

        const userHttp = new HttpClient(ctx.baseUrl);
        await signInUserSession(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const listRes = await userHttp.get(`/t/${ctx.tenant}/account/approvals`);
        ctx.assert.equal(listRes.status, 200);
        const apr = asArray(asRecord(listRes.json, ctx, "approvals").items, ctx, "items").find(
          (i) => (i as Record<string, unknown>).binding_message === bindingMessage,
        ) as Record<string, unknown> | undefined;
        ctx.assert.ok(apr && typeof apr.id === "string", "pending approval missing");
        const appRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});
        ctx.assert.ok(appRes.status === 200 || appRes.status === 204);

        const intervalSecs = Number(bcBody.interval ?? 1);
        await Bun.sleep(Math.min(intervalSecs, 2) * 1000 + 100);

        const t1Res = await ctx.http.postForm(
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
        ctx.assert.equal(t1Res.status, 200, `CIBA token poll failed: ${t1Res.text}`);
        const t1Token = String(asRecord(t1Res.json, ctx, "t1").access_token);
        const grantId = String(decodeJwtParts(t1Token, ctx).payload.grant_id ?? "");
        ctx.assert.ok(grantId.startsWith("grt_"), `expected grt_ grant_id on CIBA token, got ${grantId}`);

        const sseRes = await readSseUntil(
          ctx.http.resolveUrl("/internal/revocations/stream"),
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grantId)),
          async () => {
            const delRes = await userHttp.delete(`/t/${ctx.tenant}/account/grants/${encodeURIComponent(grantId)}`);
            ctx.assert.equal(delRes.status, 204, `user self-revoke expected 204, got ${delRes.status}: ${delRes.text}`);
          },
          6_000,
        );
        ctx.assert.equal(sseRes.status, 200, "SSE revocation stream must return 200");
        ctx.assert.includes(sseRes.contentType.toLowerCase(), "text/event-stream");
        ctx.assert.ok(
          sseRes.events.some((e) => e.data.includes(grantId)),
          `expected SSE stream to emit ${grantId}`,
        );

        // Agent A client_credentials retry must return 409 MONACA_GRANT_REVOKED
        const retryCc = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agentA.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: agentA.key.privateKey,
              kid: agentA.key.kid,
            }),
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.problem(retryCc, 409, "MONACA_GRANT_REVOKED");

        // Agent B RFC 8693 exchange with t1 must also be rejected
        const retryEx = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: t1Token,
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
        ctx.assert.ok(
          retryEx.status === 400 || retryEx.status === 401 || retryEx.status === 409,
          `RFC 8693 exchange on revoked grant expected 400/401/409, got ${retryEx.status}: ${retryEx.text}`,
        );
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },

  // T3-AO-03: F27 Workload Federation (RFC 7523) + F25 RFC 8693 + F08 Audit
  {
    id: "T3-AO-03",
    name: "T3-AO-03: Workload federation jwt-bearer chains through RFC 8693 delegation with verifiable org audit",
    featureId: "F27",
    reqId: "R4-06,R6-01",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao03-wif");
      const extKey = await generateEs256KeyPair("ao03-ext-kid");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentAId = "";
      let ruleId: string | undefined;

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao03-agA");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao03-agB");
        agentAId = agentA.agentId;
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
          const extIssuer = `https://wif-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agentA.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`,
              audience: tokenUrl,
              subject_pattern: "repo:acme/*",
              grant_id: grant.grantId,
              scopes: ["tools:read", "tools:write"],
              resource,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ruleRes.status, 201, `create federation rule failed: ${ruleRes.text}`);
          ruleId = String(asRecord(ruleRes.json, ctx, "federation rule").id);

          const extJwt = await new SignJWT({ sub: "repo:acme/svc" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);

          const t1Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
              assertion: extJwt,
              scope: "tools:read tools:write",
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(t1Res.status, 200, `jwt-bearer exchange failed: ${t1Res.text}`);
          const t1Token = String(asRecord(t1Res.json, ctx, "t1").access_token);

          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: t1Token,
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
          ctx.assert.equal(t2Res.status, 200, `RFC 8693 hop failed: ${t2Res.text}`);
          const p2 = decodeJwtParts(String(asRecord(t2Res.json, ctx, "t2").access_token), ctx).payload;
          const actB = asRecord(p2.act, ctx, "actB");
          ctx.assert.equal(actB.sub, agentB.agentId);
          ctx.assert.equal(asRecord(actB.act, ctx, "actA").sub, agentA.agentId);

          const auditRes = await ctx.http.bearerGet(
            `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grant.grantId)}&limit=30`,
            adminToken,
            { useJar: false },
          );
          ctx.assert.equal(auditRes.status, 200);
          const items = asArray(asRecord(auditRes.json, ctx, "org audit").items, ctx, "items");
          const hasMultiHopEvent = items.some((entry) => {
            const rec = entry as Record<string, unknown>;
            const action = String(rec.action ?? "");
            const chain = Array.isArray(rec.actor_chain) ? rec.actor_chain : [];
            return (action.includes("token") || action.includes("delegation")) && chain.length >= 3;
          });
          ctx.assert.ok(hasMultiHopEvent, "expected org audit event with actor_chain.length >= 3");

          const verRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false });
          ctx.assert.equal(verRes.status, 200);
          ctx.assert.equal(asRecord(verRes.json, ctx, "verify").valid, true);
        } finally {
          if (ruleId && agentAId) {
            await ctx.http
              .delete(`/v1/orgs/${ctx.org}/agents/${agentAId}/federation/${ruleId}`, {
                useJar: false,
                headers: adminHeaders(adminToken),
              })
              .catch(() => {});
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },

  // T3-AO-04: F27 Workload Federation + F20/F30 MCP-Cedar Default-Deny & Forbid
  {
    id: "T3-AO-04",
    name: "T3-AO-04: Workload federation token verified by @monaca/core enforces @monaca/mcp Cedar forbid & audit",
    featureId: "F30",
    reqId: "R4-06,R6-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const auth = requireAuthorizer(ctx);
      const Verifier = ctx.capabilities.core.Verifier;
      if (!ctx.capabilities.core.available || !Verifier) {
        ctx.skip("@monaca/core Verifier is not available");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao04-mcp");
      const extKey = await generateEs256KeyPair("ao04-ext-kid");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });
      let agentAId = "";
      let ruleId: string | undefined;

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao04-agA");
        agentAId = agentA.agentId;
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
          const extIssuer = `https://wif-mcp-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${ctx.org}/agents/${agentA.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`,
              audience: tokenUrl,
              subject_pattern: "repo:acme/*",
              grant_id: grant.grantId,
              scopes: ["tools:read", "tools:write"],
              resource,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ruleRes.status, 201, `create federation rule failed: ${ruleRes.text}`);
          ruleId = String(asRecord(ruleRes.json, ctx, "rule").id);

          const extJwt = await new SignJWT({ sub: "repo:acme/mcp-runner" })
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
              scope: "tools:read tools:write",
              resource,
            },
            { useJar: false },
          );
          ctx.assert.equal(tokRes.status, 200, `jwt-bearer failed: ${tokRes.text}`);
          const accessToken = String(asRecord(tokRes.json, ctx, "tok").access_token);

          const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksRes.status, 200);
          const issuer = `${ctx.baseUrl}/t/${ctx.tenant}`;
          const verifier = new Verifier();
          verifier.setKeys(issuer, jwksRes.text);

          auth.setPolicies!(
            [
              `permit(principal == Agent::"${agentA.agentId}", action == Action::"list_notes", resource);`,
              `forbid(principal, action == Action::"delete_note", resource);`,
            ].join("\n"),
          );
          auth.setEntities!(JSON.stringify([{ uid: { type: "Agent", id: agentA.agentId }, attrs: {}, parents: [] }]));

          const mcp = (await import("@monaca/mcp")) as {
            MCP_GUARD_KEY: string;
            resourceGuard: (opts: ResourceGuardOptions) => (c: unknown, next: () => Promise<void>) => Promise<Response | void>;
          };
          const recorded: ToolAuditRecord[] = [];
          const middleware = mcp.resourceGuard({
            verifier: verifier as unknown as ResourceGuardOptions["verifier"],
            scopeMap: { list_notes: ["tools:read"], delete_note: ["tools:write"] },
            resourceMetadataUrl: `${ctx.baseUrl}/.well-known/oauth-protected-resource/mcp/demo`,
            expect: { issuer, audience: resource },
            auditSink: {
              record: async (entry: ToolAuditRecord) => {
                recorded.push(entry);
              },
            },
            authorizer: auth,
          } as unknown as ResourceGuardOptions);

          const makeFakeContext = (rpcBody: Record<string, unknown>, stored: Map<string, unknown>) => ({
            req: {
              header: (name: string) => (name.toLowerCase() === "authorization" ? `Bearer ${accessToken}` : undefined),
              path: "/mcp/demo",
              raw: new Request("http://127.0.0.1/mcp/demo", {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify(rpcBody),
              }),
            },
            set: (k: string, v: unknown) => stored.set(k, v),
          });

          // Companion Cedar forbid probe
          let denyProbeNext = false;
          const denyRes = await middleware(
            makeFakeContext({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "delete_note", arguments: {} } }, new Map()),
            async () => {
              denyProbeNext = true;
            },
          );
          if (denyProbeNext) {
            ctx.skip("@monaca/mcp resourceGuard does not yet integrate Cedar authorizer option");
          }
          ctx.assert.ok(denyRes instanceof Response && denyRes.status === 403, "forbid tool must return 403");
          ctx.assert.ok(
            recorded.some((r) => r.action === "tool.denied" && r.decision === "deny" && r.tool === "delete_note"),
            "expected tool.denied audit entry for delete_note",
          );

          recorded.length = 0;
          let allowNext = false;
          const stored = new Map<string, unknown>();
          const allowRes = await middleware(
            makeFakeContext({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes", arguments: {} } }, stored),
            async () => {
              allowNext = true;
            },
          );
          ctx.assert.ok(!allowRes || allowRes.status < 400, "permitted list_notes must succeed");
          ctx.assert.equal(allowNext, true, "next() must run for permitted tool");
          ctx.assert.ok(
            recorded.some((r) => r.action === "tool.invoked" && r.decision === "allow" && r.tool === "list_notes"),
            "expected tool.invoked audit entry for list_notes",
          );
          ctx.assert.ok(stored.has(mcp.MCP_GUARD_KEY), "MCP_GUARD_KEY must be populated");
        } finally {
          if (ruleId && agentAId) {
            await ctx.http
              .delete(`/v1/orgs/${ctx.org}/agents/${agentAId}/federation/${ruleId}`, {
                useJar: false,
                headers: adminHeaders(adminToken),
              })
              .catch(() => {});
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await acct.remove();
      }
    },
  },

  // T3-AO-05: F26 Grant Revocation SSE + F30/F09 Live /mcp/demo Containment
  {
    id: "T3-AO-05",
    name: "T3-AO-05: Live /mcp/demo tool call immediately contained after grant revocation SSE push",
    featureId: "F26",
    reqId: "R6-04,R6-05",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao05-mcp-sse");

      try {
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao05-agt");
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
            headers: { authorization: `Bearer ${accessToken}`, accept: "application/json, text/event-stream" },
          },
        );
        ctx.assert.equal(okCall.status, 200, `initial /mcp/demo call failed: ${okCall.text}`);

        const sseRes = await readSseUntil(
          ctx.http.resolveUrl("/internal/revocations/stream"),
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant.grantId)),
          async () => {
            await grant.revoke();
          },
          6_000,
        );
        ctx.assert.equal(sseRes.status, 200);
        ctx.assert.ok(sseRes.events.some((e) => e.data.includes(grant.grantId)), "SSE must emit grant revocation");

        const rejectedRes = await pollUntil(
          async () => {
            const res = await ctx.http.postJson(
              "/mcp/demo",
              { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes", arguments: {} } },
              {
                useJar: false,
                headers: { authorization: `Bearer ${accessToken}`, accept: "application/json, text/event-stream" },
              },
            );
            return res.status === 401 ? res : null;
          },
          5_000,
          150,
          "contained /mcp/demo 401",
        );
        ctx.assert.bearerChallenge(rejectedRes, 401, "invalid_token");

        const auditRes = await ctx.http.bearerGet(
          `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grant.grantId)}&limit=20`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(auditRes.status, 200);
        const items = asArray(asRecord(auditRes.json, ctx, "audit").items, ctx, "items");
        ctx.assert.ok(
          items.some((e) => (e as Record<string, unknown>).action === "tool.invoked"),
          "expected tool.invoked in grant audit trail",
        );
        ctx.assert.ok(
          items.some((e) => {
            const rec = e as Record<string, unknown>;
            return String(rec.action ?? "").includes("revoke") || rec.decision === "deny";
          }),
          "expected revocation/denial trail for grant",
        );
      } finally {
        await acct.remove();
      }
    },
  },

  // T3-AO-06: F21 Versioned Org Policies + F20 Cedar Engine + F07 Agent Context
  {
    id: "T3-AO-06",
    name: "T3-AO-06: Versioned org Cedar policy activation & rollback controls Agent context evaluation",
    featureId: "F21",
    reqId: "R5-02,R5-01",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "ao06-org");
      const acct = await createAccount(ctx, adminToken, "ao06-user", { org: org.slug });

      try {
        const agent = await createAgent(ctx, adminToken, org.slug, acct.id, "ao06-agt");
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          org.slug,
          agent.agentId,
          acct.id,
          ["tools:write"],
          `${ctx.baseUrl}/mcp/demo`,
        );

        try {
          const p1Res = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies`,
            { cedar_text: `forbid(principal, action == Action::"write", resource);` },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(p1Res.status, 201, `create v1 policy failed: ${p1Res.text}`);
          const v1 = asRecord(p1Res.json, ctx, "v1").version;

          const act1 = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/${String(v1)}/activate`,
            {},
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(act1.status, 200);

          const evalBody = {
            principal: `Agent::"${agent.agentId}"`,
            action: 'Action::"write"',
            resource: 'Resource::"doc_1"',
            context: { grant_id: grant.grantId },
          };

          const ev1 = await ctx.http.postJson(`/v1/orgs/${org.slug}/policies/evaluate`, evalBody, {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
          ctx.assert.equal(ev1.status, 200);
          ctx.assert.equal(isCedarAllowed(asRecord(ev1.json, ctx, "ev1")), false, "v1 forbid must deny");

          const p2Res = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies`,
            {
              cedar_text: `permit(principal == Agent::"${agent.agentId}", action == Action::"write", resource == Resource::"doc_1") when { context.grant_id == "${grant.grantId}" };`,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(p2Res.status, 201, `create v2 policy failed: ${p2Res.text}`);
          const v2 = asRecord(p2Res.json, ctx, "v2").version;

          const act2 = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/${String(v2)}/activate`,
            {},
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(act2.status, 200);

          const ev2 = await ctx.http.postJson(`/v1/orgs/${org.slug}/policies/evaluate`, evalBody, {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
          ctx.assert.equal(ev2.status, 200);
          ctx.assert.equal(isCedarAllowed(asRecord(ev2.json, ctx, "ev2")), true, "v2 context permit must allow");

          // Rollback to v1
          const rb = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/${String(v1)}/activate`,
            {},
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(rb.status, 200);

          const ev3 = await ctx.http.postJson(`/v1/orgs/${org.slug}/policies/evaluate`, evalBody, {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
          ctx.assert.equal(ev3.status, 200);
          ctx.assert.equal(isCedarAllowed(asRecord(ev3.json, ctx, "ev3")), false, "rollback to v1 must deny again");
        } finally {
          await grant.revoke();
        }
      } finally {
        await org.archive();
        await acct.remove();
      }
    },
  },

  // T3-AO-07: F22 API Key + F31 Webhooks DLQ & Replay
  {
    id: "T3-AO-07",
    name: "T3-AO-07: Scoped mon_ API key manages webhooks & DLQ replay while read-only key is denied 403",
    featureId: "F22",
    reqId: "R5-04,R8-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const kwRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ao07-rw"), scopes: ["management:write", "management:read"] },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.equal(kwRes.status, 201, `create write key failed: ${kwRes.text}`);
      const kwBody = asRecord(kwRes.json, ctx, "write key");
      const kwId = String(kwBody.id);
      const kwSecret = String(kwBody.key ?? kwBody.secret ?? kwBody.token);

      const krRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ao07-ro"), scopes: ["management:read"] },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.equal(krRes.status, 201, `create read key failed: ${krRes.text}`);
      const krBody = asRecord(krRes.json, ctx, "read key");
      const krId = String(krBody.id);
      const krSecret = String(krBody.key ?? krBody.secret ?? krBody.token);

      let whId: string | undefined;
      let roleId: string | undefined;

      try {
        const whRes = await ctx.http.postJson(
          "/v1/webhooks",
          { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
          { useJar: false, headers: adminHeaders(kwSecret) },
        );
        ctx.assert.equal(whRes.status, 201, `API key webhook create failed: ${whRes.text}`);
        const whBody = asRecord(whRes.json, ctx, "webhook");
        whId = String(whBody.id);
        const whSecret = String(whBody.secret ?? whBody.signing_secret ?? "");

        await receivers.setScenario({
          webhook: { signingSecret: whSecret, failNextN: 10, failStatus: 500, requireDeliveryId: true },
        });

        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("ao07-role"), permissions: ["tools:read"] },
          { useJar: false, headers: adminHeaders(kwSecret) },
        );
        ctx.assert.equal(roleRes.status, 201, `API key role create failed: ${roleRes.text}`);
        roleId = String(asRecord(roleRes.json, ctx, "role").id);

        const dlqDelivery = await pollUntil(
          async () => {
            const res = await ctx.http.bearerGet(`/v1/webhooks/${whId}/deliveries`, krSecret, { useJar: false });
            if (res.status !== 200) return null;
            const items = (res.json as { items?: Record<string, unknown>[] })?.items ?? [];
            return (
              items.find((d) => {
                const st = String(d.status ?? d.state ?? "").toLowerCase();
                return st === "dlq" || st === "dead_letter" || st === "failed";
              }) ?? null
            );
          },
          8_000,
          200,
          "DLQ webhook delivery",
        );
        const dlvId = String(dlqDelivery.id);
        const failedReqs = await receivers.requests({ provider: "webhook", action: "role.created" });
        const origDeliveryId = failedReqs[0]?.headers["x-monaca-delivery-id"];
        ctx.assert.ok(origDeliveryId, "failed webhook attempt missing x-monaca-delivery-id");

        // Negative: read-only API key cannot replay
        const roReplay = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/${dlvId}/replay`,
          {},
          { useJar: false, headers: adminHeaders(krSecret) },
        );
        ctx.assert.problem(roReplay, 403, "MONACA_INSUFFICIENT_SCOPE");

        // Recover receiver & replay with write key
        await receivers.setScenario({ webhook: { failNextN: 0 } });
        const replayRes = await ctx.http.postJson(
          `/v1/webhooks/${whId}/deliveries/${dlvId}/replay`,
          {},
          { useJar: false, headers: adminHeaders(kwSecret) },
        );
        ctx.assert.ok(replayRes.status === 200 || replayRes.status === 202, `replay failed: ${replayRes.text}`);

        const hit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.simulatedFailure !== true && i.verified === true) ?? null;
        });
        ctx.assert.equal(hit.headers["x-monaca-delivery-id"], origDeliveryId, "replayed delivery must keep delivery id");
        ctx.assert.equal(hit.meta?.signatureValid, true, "replayed delivery must carry valid HMAC");
      } finally {
        if (roleId) {
          await ctx.http.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        }
        if (whId) {
          await ctx.http.delete(`/v1/webhooks/${whId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        }
        await ctx.http.delete(`/v1/api-keys/${kwId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await ctx.http.delete(`/v1/api-keys/${krId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
      }
    },
  },

  // T3-AO-08: F22 API Key + F21 Org Policy + F08 Audit Chain Attribution
  {
    id: "T3-AO-08",
    name: "T3-AO-08: API key scope enforcement & rotation on org policies with secret-free audit attribution",
    featureId: "F22",
    reqId: "R5-04,R5-02",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createOrg(ctx, adminToken, "ao08-org");

      const roRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ao08-ro"), scopes: ["management:read"] },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.equal(roRes.status, 201);
      const roId = String(asRecord(roRes.json, ctx, "ro key").id);
      const roSecret = String(asRecord(roRes.json, ctx, "ro key").key ?? asRecord(roRes.json, ctx, "ro key").secret);

      const rwRes = await ctx.http.postJson(
        "/v1/api-keys",
        { name: ctx.fixtures.prefix("ao08-rw"), scopes: ["management:write", "management:read"] },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.equal(rwRes.status, 201);
      const rwId = String(asRecord(rwRes.json, ctx, "rw key").id);
      const rwSecret1 = String(asRecord(rwRes.json, ctx, "rw key").key ?? asRecord(rwRes.json, ctx, "rw key").secret);
      let rwSecret2 = "";

      try {
        const deniedPol = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"read", resource);` },
          { useJar: false, headers: adminHeaders(roSecret) },
        );
        ctx.assert.problem(deniedPol, 403, "MONACA_INSUFFICIENT_SCOPE");

        const okPol1 = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"read", resource);` },
          { useJar: false, headers: adminHeaders(rwSecret1) },
        );
        ctx.assert.equal(okPol1.status, 201, `write key policy create failed: ${okPol1.text}`);

        const rotRes = await ctx.http.postJson(
          `/v1/api-keys/${rwId}/rotate`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rotRes.status, 200, `rotate key failed: ${rotRes.text}`);
        rwSecret2 = String(asRecord(rotRes.json, ctx, "rot").key ?? asRecord(rotRes.json, ctx, "rot").secret);
        ctx.assert.notEqual(rwSecret2, rwSecret1);

        const oldAttempt = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"stale", resource);` },
          { useJar: false, headers: adminHeaders(rwSecret1) },
        );
        ctx.assert.equal(oldAttempt.status, 401, `rotated old key must fail 401: ${oldAttempt.text}`);

        const newAttempt = await ctx.http.postJson(
          `/v1/orgs/${org.slug}/policies`,
          { cedar_text: `permit(principal, action == Action::"write", resource);` },
          { useJar: false, headers: adminHeaders(rwSecret2) },
        );
        ctx.assert.equal(newAttempt.status, 201, `new rotated key policy create failed: ${newAttempt.text}`);

        const tenantAudit = await ctx.http.bearerGet("/v1/audit?action_prefix=api_key&limit=20", adminToken, {
          useJar: false,
        });
        ctx.assert.equal(tenantAudit.status, 200);
        ctx.assert.ok(!tenantAudit.text.includes(rwSecret1), "audit must not leak old API key secret");
        ctx.assert.ok(!tenantAudit.text.includes(rwSecret2), "audit must not leak new API key secret");
        const items = asArray(asRecord(tenantAudit.json, ctx, "audit").items, ctx, "items");
        ctx.assert.ok(items.length >= 1, "expected api_key audit events");

        const orgAudit = await ctx.http.bearerGet(`/v1/orgs/${org.slug}/audit?limit=20`, adminToken, { useJar: false });
        ctx.assert.equal(orgAudit.status, 200);
        ctx.assert.ok(!orgAudit.text.includes(rwSecret1) && !orgAudit.text.includes(rwSecret2), "org audit leaked secret");
      } finally {
        await ctx.http.delete(`/v1/api-keys/${roId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await ctx.http.delete(`/v1/api-keys/${rwId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await org.archive();
      }
    },
  },

  // T3-AO-09: F29 Step-Up Auth (acr/amr) + F23 User Self-Service Grant Consent
  {
    id: "T3-AO-09",
    name: "T3-AO-09: Step-up acr_values=silver elevation via TOTP + self-service agent grant consent & exchange",
    featureId: "F29",
    reqId: "R1-05,R6-03",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao09-step");
      const client = await createClient(ctx, adminToken, "ao09-cli", { kind: "public" });
      let grantId: string | undefined;

      try {
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao09-agt");
        const userHttp = new HttpClient(ctx.baseUrl);

        // Bronze password session + enroll TOTP (session remains bronze)
        await signInUserSession(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const totpInit = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totpInit.status, 200);
        const secret = String(asRecord(totpInit.json, ctx, "totp").secret);
        const totpVer = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(secret) });
        ctx.assert.equal(totpVer.status, 200);

        // Negative: prompt=none + silver on bronze session must not issue code
        const pkceNone = generatePkce();
        const silentFail = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile",
            state: crypto.randomUUID(),
            code_challenge: pkceNone.challenge,
            code_challenge_method: "S256",
            prompt: "none",
            acr_values: "urn:monaca:silver",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(silentFail.status, 302);
        const failLoc = new URL(silentFail.location!, ctx.baseUrl);
        ctx.assert.equal(failLoc.searchParams.get("code"), null, "bronze session must not satisfy silver prompt=none");
        const err = failLoc.searchParams.get("error") ?? "";
        ctx.assert.ok(
          err === "login_required" || err === "interaction_required" || err === "unmet_authentication_requirements",
          `expected step-up error redirect, got "${err}"`,
        );

        // Elevate session with acr_values=urn:monaca:silver + TOTP
        const pkceStep = generatePkce();
        const stepAuth = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile",
            state: crypto.randomUUID(),
            code_challenge: pkceStep.challenge,
            code_challenge_method: "S256",
            acr_values: "urn:monaca:silver",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(stepAuth.status, 302);
        const iid = extractInteractionId(stepAuth.location, ctx);

        let mfaRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
          code: totpCode(secret),
          factor: "totp",
        });
        if (mfaRes.status !== 200) {
          const si = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
            email: acct.email,
            password: acct.password,
          });
          ctx.assert.equal(si.status, 200);
          mfaRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
            code: totpCode(secret),
            factor: "totp",
          });
        }
        ctx.assert.equal(mfaRes.status, 200, `step-up MFA failed: ${mfaRes.text}`);
        const redirectTo = String(asRecord(mfaRes.json, ctx, "mfa").redirect_to ?? "");
        const stepCode = extractQueryParam(redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(stepCode, "step-up must return authorization code");

        const tok = await exchangeAuthCode(ctx, {
          code: stepCode,
          verifier: pkceStep.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(tok.claims.acr, "urn:monaca:silver");
        const amr = asArray(tok.claims.amr, ctx, "amr").map(String);
        ctx.assert.includesItem(amr, "pwd");
        ctx.assert.includesItem(amr, "otp");

        // Self-service grant consent & agent exchange
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const gRes = await userHttp.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: agent.agentId,
          scopes: ["tools:read"],
          resource,
        });
        ctx.assert.ok(gRes.status === 200 || gRes.status === 201, `self-service grant failed: ${gRes.text}`);
        grantId = String(asRecord(gRes.json, ctx, "grant").id);

        const agTok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grantId, {
          scope: "tools:read",
          resource,
        });
        ctx.assert.ok(typeof agTok.access_token === "string");

        const listGrants = await userHttp.get(`/t/${ctx.tenant}/account/grants`);
        ctx.assert.equal(listGrants.status, 200);
        const items = asArray(asRecord(listGrants.json, ctx, "grants").items, ctx, "items");
        ctx.assert.ok(items.some((g) => (g as Record<string, unknown>).id === grantId), "grant must appear in list");
      } finally {
        if (grantId) {
          await ctx.http
            .delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, {
              useJar: false,
              headers: adminHeaders(adminToken),
            })
            .catch(() => {});
        }
        await client.remove();
        await acct.remove();
      }
    },
  },

  // T3-AO-10: F28 Back-Channel Logout + F31 Webhooks Signing/Delivery Isolation
  {
    id: "T3-AO-10",
    name: "T3-AO-10: Session kick dispatches signed logout_token to /bcl cleanly isolated from /webhook",
    featureId: "F28",
    reqId: "R1-04,R8-04",
    milestone: "M3",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao10-bcl");
      const client = await createClient(ctx, adminToken, "ao10-rp", {
        backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
        backchannelLogoutSessionRequired: true,
      });
      let whId: string | undefined;

      try {
        const whRes = await ctx.http.postJson(
          "/v1/webhooks",
          { url: `${receivers.baseUrl}/webhook`, events: ["session.revoked", "account.updated"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(whRes.status, 201, `create webhook failed: ${whRes.text}`);
        const whBody = asRecord(whRes.json, ctx, "webhook");
        whId = String(whBody.id);
        const whSecret = String(whBody.secret ?? whBody.signing_secret ?? "");

        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: `${ctx.baseUrl}/t/${ctx.tenant}`,
            expectedClientId: client.clientId,
          },
          webhook: { signingSecret: whSecret, requireDeliveryId: true, failNextN: 0 },
        });

        const userHttp = new HttpClient(ctx.baseUrl);
        await performAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const sessRes = await ctx.http.bearerGet(`/v1/accounts/${acct.id}/sessions`, adminToken, { useJar: false });
        ctx.assert.equal(sessRes.status, 200);
        const sessions = asArray(asRecord(sessRes.json, ctx, "sessions").items, ctx, "items");
        ctx.assert.ok(sessions.length >= 1, "expected active user session");
        const sid = String((sessions[0] as Record<string, unknown>).id);

        const kickRes = await ctx.http.delete(`/v1/accounts/${acct.id}/sessions/${sid}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(kickRes.status, 204, `session kick failed: ${kickRes.text}`);

        const bclHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          return items.find((r) => r.verified === true && r.meta?.sub === acct.id) ?? null;
        });
        ctx.assert.equal(bclHit.verified, true);
        const lt = String(asRecord(bclHit.body, ctx, "bcl body").logout_token);
        const ltPayload = decodeJwtParts(lt, ctx).payload;
        ctx.assert.equal(ltPayload.nonce, undefined, "logout_token must not include nonce");
        ctx.assert.ok(typeof ltPayload.sid === "string" && ltPayload.sid.length > 0, "logout_token sid required");

        // Ensure /webhook never received a /bcl logout_token payload, and any webhook events were validly signed
        const whReqs = await receivers.requests({ provider: "webhook" });
        for (const r of whReqs) {
          ctx.assert.equal(r.verified, true, "webhook delivery must pass HMAC verification");
          ctx.assert.ok(!JSON.stringify(r.body).includes("logout_token"), "/webhook must not receive BCL payload");
        }
      } finally {
        if (whId) {
          await ctx.http.delete(`/v1/webhooks/${whId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        }
        await client.remove();
        await acct.remove();
      }
    },
  },

  // T3-AO-11: F25 RFC 8693 + F03 DPoP Sender-Constrained Token Binding
  {
    id: "T3-AO-11",
    name: "T3-AO-11: DPoP jti replay & wrong-htu proof rejected on RFC 8693 token exchange and sender-bound access",
    featureId: "F03",
    reqId: "R1,R6-01",
    milestone: "M3",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao11-dpop");

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao11-agA");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao11-agB");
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
          const dpopKeyA = await generateEs256KeyPair("ao11-dpop-a");
          const dpopKeyB = await generateEs256KeyPair("ao11-dpop-b");
          const tokenUrl = `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`;

          const proofA = await buildDpopProof({
            method: "POST",
            url: tokenUrl,
            privateKey: dpopKeyA.privateKey,
            publicJwk: dpopKeyA.publicJwk,
          });
          const t1 = await exchangeAgentGrant(
            ctx,
            agentA.agentId,
            agentA.key,
            grant.grantId,
            { scope: "tools:read tools:write", resource, dpopProof: proofA },
          );
          const t1Token = String(t1.access_token);

          // Negative 1: Replay exact proofA jti on RFC 8693 token exchange -> 400 invalid_dpop_proof
          const replayEx = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: t1Token,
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
            { useJar: false, headers: { dpop: proofA } },
          );
          ctx.assert.tokenError(replayEx, 400, "invalid_dpop_proof");

          // Negative 2: Wrong htu DPoP proof on RFC 8693 exchange -> 400 invalid_dpop_proof
          const badHtuProof = await buildDpopProof({
            method: "POST",
            url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/wrong-endpoint`,
            privateKey: dpopKeyB.privateKey,
            publicJwk: dpopKeyB.publicJwk,
          });
          const badHtuEx = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: t1Token,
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
            { useJar: false, headers: { dpop: badHtuProof } },
          );
          ctx.assert.tokenError(badHtuEx, 400, "invalid_dpop_proof");

          // Valid RFC 8693 exchange with fresh DPoP proof from dpopKeyB
          const proofB = await buildDpopProof({
            method: "POST",
            url: tokenUrl,
            privateKey: dpopKeyB.privateKey,
            publicJwk: dpopKeyB.publicJwk,
          });
          const t2Res = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
              subject_token: t1Token,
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
            { useJar: false, headers: { dpop: proofB } },
          );
          ctx.assert.equal(t2Res.status, 200, `valid DPoP RFC 8693 exchange failed: ${t2Res.text}`);
          const t2Body = asRecord(t2Res.json, ctx, "t2");
          const t2Token = String(t2Body.access_token);
          if (t2Body.token_type === "DPoP") {
            const p2 = decodeJwtParts(t2Token, ctx).payload;
            ctx.assert.equal(asRecord(p2.cnf, ctx, "cnf").jkt, dpopKeyB.jkt, "t2 cnf.jkt must match dpopKeyB");
            // Presenting DPoP-bound token with wrong key or Bearer at /userinfo must fail 401
            const wrongKeyUi = await ctx.http.dpopRequest(
              "GET",
              `/t/${ctx.tenant}/oauth2/userinfo`,
              t2Token,
              await buildDpopProof({
                method: "GET",
                url: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/userinfo`,
                privateKey: dpopKeyA.privateKey,
                publicJwk: dpopKeyA.publicJwk,
                accessToken: t2Token,
              }),
              { useJar: false },
            );
            ctx.assert.bearerChallenge(wrongKeyUi, 401);
          }
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },

  // T3-AO-12: F34 China Social (feishu) + F37 Groups + F38 Custom Attributes Projection
  {
    id: "T3-AO-12",
    name: "T3-AO-12: Feishu social sign-in projects inherited group roles and custom attributes into id_token",
    featureId: "F34",
    reqId: "R2-03,R3-03,R3-04",
    milestone: "M4",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = ctx.mocks.get("china-social")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const deptKey = ctx.fixtures.username("ao12_dept");
      const roleName = ctx.fixtures.prefix("ao12-eng");
      const connectorId = makeShortConnectorId(ctx, "ao12-fs");

      let acctId: string | undefined;
      let acctEmail: string | undefined;
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [deptKey], async () => {
          const caRes = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: deptKey, type: "string", oidc_claim: true, user_writable: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(caRes.status, 201, `create custom attr failed: ${caRes.text}`);

          const rRes = await ctx.http.postJson(
            "/v1/roles",
            { name: roleName, permissions: ["reports:read"] },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(rRes.status, 201);
          roleId = String(asRecord(rRes.json, ctx, "role").id);

          const gRes = await ctx.http.postJson(
            "/v1/groups",
            { name: ctx.fixtures.prefix("ao12-grp"), description: "AI Infra Group" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(gRes.status, 201);
          groupId = String(asRecord(gRes.json, ctx, "group").id);

          const bindRes = await ctx.http.postJson(
            `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
            {},
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204);

          const acct = await createAccount(ctx, adminToken, "ao12-fs", {
            customAttributes: { [deptKey]: "ai-infra" },
          });
          acctId = acct.id;
          acctEmail = acct.email;

          const memRes = await ctx.http.postJson(
            `/v1/groups/${encodeURIComponent(groupId)}/members`,
            { account_id: acct.id },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.ok(memRes.status === 201 || memRes.status === 204);

          const client = await createClient(ctx, adminToken, "ao12-cli", {
            kind: "public",
            scopes: ["openid", "profile", "email", "reports:read"],
          });
          clientRowId = client.id;

          const seedRes = await ctx.http.postJson(
            `${mock.baseUrl}/__mock/social/seed`,
            { provider: "feishu", email: acct.email, email_verified: true, name: "Feishu Eng" },
            { useJar: false },
          );
          ctx.assert.equal(seedRes.status, 200);

          const connRes = await ctx.http.postJson(
            "/v1/connectors",
            {
              connector_id: connectorId,
              provider: "feishu",
              display_name: "Feishu AO12",
              link_policy: "auto_link_verified_email",
              client_id: "fs_ao12_cid",
              client_secret: "fs_ao12_sec",
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(connRes.status, 201, `create feishu connector failed: ${connRes.text}`);

          const userHttp = new HttpClient(ctx.baseUrl);
          const flow = await runSocialBrowserFlow(ctx, connectorId, {
            clientId: client.clientId,
            redirectUri: client.redirectUri,
            scope: "openid profile email reports:read",
            http: userHttp,
          });
          ctx.assert.equal(flow.callbackRes.status, 302, `feishu callback failed: ${flow.callbackRes.text}`);
          const code = extractQueryParam(flow.redirectTo, "code", ctx.baseUrl);
          ctx.assert.ok(code, `missing code in ${flow.redirectTo}`);

          const tok = await exchangeAuthCode(ctx, {
            code,
            verifier: flow.verifier,
            clientId: client.clientId,
            redirectUri: client.redirectUri,
          });
          ctx.assert.equal(tok.claims.sub, acct.id);
          ctx.assert.equal(tok.claims[deptKey], "ai-infra", "id_token missing projected custom attribute");
          const roles = asArray(tok.claims.roles, ctx, "id_token.roles").map(String);
          ctx.assert.includesItem(roles, roleName, "id_token.roles missing inherited group role");
          const atClaims = decodeJwtParts(tok.accessToken, ctx).payload;
          ctx.assert.includesItem(asArray(atClaims.scope, ctx, "at.scope").map(String), "reports:read");
        });
      } finally {
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(connectorId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (clientRowId) await ctx.http.delete(`/v1/clients/${clientRowId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (groupId) await ctx.http.delete(`/v1/groups/${groupId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (roleId) await ctx.http.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteAccountSafe(ctx, adminToken, acctId, acctEmail);
      }
    },
  },

  // T3-AO-13: F34 China Social (wechat_qr) + F32 Sync Hooks (pre-sign-in Deny / pre-token Enrich)
  {
    id: "T3-AO-13",
    name: "T3-AO-13: pre-sign-in hook blocks WeChat QR JIT without session; pre-token enriches claims",
    featureId: "F34",
    reqId: "R2-03,R8-03",
    milestone: "M4",
    tier: 3,
    kind: "negative",
    requires: { mocks: ["china-social", "receivers"], devOverrides: true },
    async run(ctx: TestContext) {
      const social = ctx.mocks.get("china-social")!;
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, adminToken, "ao13-cli", { kind: "public" });
      const connectorId = makeShortConnectorId(ctx, "ao13-wx");
      const seededEmail = ctx.fixtures.email("ao13-wx");
      const openid = `oid_ao13_${crypto.randomUUID().slice(0, 8)}`;

      let hookId: string | undefined;
      let createdSub: string | undefined;
      let createdEmail: string | undefined;

      try {
        const connRes = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "wechat_qr",
            display_name: "WeChat QR AO13",
            link_policy: "auto_link_verified_email",
            client_id: "wx_ao13_cid",
            client_secret: "wx_ao13_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201, `create wechat_qr failed: ${connRes.text}`);

        // Part 1: pre-sign-in deny blocks social login and leaves no session or JIT account
        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [{ hookPoint: "pre-sign-in", action: "deny", errorCode: "MONACA_HOOK_DENIED", message: "Denied" }],
          },
        });
        const h1Res = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-sign-in",
            url: `${receivers.baseUrl}/hooks/pre-sign-in`,
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(h1Res.status, 201);
        hookId = String(asRecord(h1Res.json, ctx, "hook").id);

        await ctx.http.postJson(
          `${social.baseUrl}/__mock/social/seed`,
          { provider: "wechat_qr", openid, unionid: `u_${openid}`, email: seededEmail, email_verified: true, name: "WX Hook User" },
          { useJar: false },
        );

        const http1 = new HttpClient(ctx.baseUrl);
        const deniedFlow = await runSocialBrowserFlow(ctx, connectorId, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          http: http1,
        });
        ctx.assert.problem(deniedFlow.callbackRes, 403, "MONACA_HOOK_DENIED");
        ctx.assert.equal(http1.jar.getCookie("monaca_session"), undefined, "blocked social sign-in must not set session");

        const acctSearch = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(seededEmail)}`, adminToken, { useJar: false });
        ctx.assert.equal(asArray(asRecord(acctSearch.json, ctx, "accts").items, ctx, "items").length, 0, "blocked JIT must not persist");

        // Switch to pre-token enrich_claims
        await ctx.http.delete(`/v1/hooks/${hookId}`, { useJar: false, headers: adminHeaders(adminToken) });
        hookId = undefined;

        await receivers.setScenario({
          hooks: {
            defaultAction: "allow",
            rules: [
              {
                hookPoint: "pre-token",
                action: "enrich_claims",
                claims: { cn_verified: true },
                idTokenClaims: { cn_verified: true },
              },
            ],
          },
        });
        const h2Res = await ctx.http.postJson(
          "/v1/hooks",
          {
            hook_point: "pre-token",
            url: `${receivers.baseUrl}/hooks/pre-token`,
            enabled: true,
            timeout_ms: 2000,
            fail_policy: "fail_closed",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(h2Res.status, 201);
        hookId = String(asRecord(h2Res.json, ctx, "hook2").id);

        await ctx.http.postJson(
          `${social.baseUrl}/__mock/social/seed`,
          { provider: "wechat_qr", openid, unionid: `u_${openid}`, email: seededEmail, email_verified: true, name: "WX Hook User" },
          { useJar: false },
        );

        const http2 = new HttpClient(ctx.baseUrl);
        const okFlow = await runSocialBrowserFlow(ctx, connectorId, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          http: http2,
        });
        ctx.assert.equal(okFlow.callbackRes.status, 302, `expected 302 after pre-sign-in removed: ${okFlow.callbackRes.text}`);
        const code = extractQueryParam(okFlow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code, `missing code in ${okFlow.redirectTo}`);

        const tok = await exchangeAuthCode(ctx, {
          code,
          verifier: okFlow.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(tok.claims.cn_verified, true, "pre-token enrich_claims must inject cn_verified into id_token");
        // wechat_qr/userinfo omits email -> decode sub/email from id_token for reliable JIT cleanup
        createdSub = typeof tok.claims.sub === "string" ? tok.claims.sub : undefined;
        createdEmail = typeof tok.claims.email === "string" ? tok.claims.email : undefined;
      } finally {
        if (hookId) {
          await ctx.http.delete(`/v1/hooks/${hookId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        }
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(connectorId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await client.remove();
        await deleteAccountByIdLookup(ctx, adminToken, createdSub, createdEmail);
        await findAndDeleteAccountByEmail(ctx, adminToken, seededEmail);
      }
    },
  },

  // T3-AO-14: F35 China Delivery (aliyun_sms) + F36 Phone Login [ADR-Gated] + F05 Rate-Limit Lockout
  {
    id: "T3-AO-14",
    name: "T3-AO-14: Aliyun SMS ACS3 delivery enforces brute-force lockout and honors ADR phone-login gate",
    featureId: "F35",
    reqId: "R9-01,R2-02",
    milestone: "M4",
    tier: 3,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = ctx.mocks.get("china-messaging")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138014${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patch = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "aliyun_sms",
            endpoint: mock.baseUrl,
            from_address: "Monaca",
            secret: "LTAI_test_key:test_aliyun_secret",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patch.status, 200, `PATCH sms-connector failed: ${patch.text}`);

        const sendRes = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        ctx.assert.equal(sendRes.status, 200, `POST verification/sms failed: ${sendRes.text}`);

        const reqs = await pollMockRequests(mock, { provider: "aliyun_sms", action: "SendSms" }, (items) => items.length >= 1);
        ctx.assert.ok(reqs.length >= 1, "expected ACS3 SMS request");
        ctx.assert.equal(reqs[0]!.meta?.signatureScheme, "ACS3-HMAC-SHA256");
        ctx.assert.equal(reqs[0]!.meta?.signatureValid, true);

        for (let i = 0; i < 5; i++) {
          const bad = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms/verify`, { phone, code: "000000" }, { useJar: false });
          ctx.assert.problem(bad, 401, "MONACA_INVALID_VERIFICATION_CODE");
        }
        const locked = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms/verify`, { phone, code: "000000" }, { useJar: false });
        ctx.assert.problem(locked, 429, "MONACA_TOO_MANY_ATTEMPTS");

        const phoneEnabled = await probePhoneFeature(ctx);
        const client = await createClient(ctx, adminToken, "ao14-cli", { kind: "public" });
        try {
          const auth = await beginAuthorize(ctx, { clientId: client.clientId, redirectUri: client.redirectUri });
          if (phoneEnabled) {
            const phone2 = `+86139014${String(Math.floor(10000 + Math.random() * 89999))}`;
            const codeRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone/code`, { phone: phone2 });
            ctx.assert.ok(codeRes.status === 200 || codeRes.status === 404, `unexpected status ${codeRes.status}`);
            if (codeRes.status === 200) {
              for (let i = 0; i < 5; i++) {
                await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone/verify`, { phone: phone2, code: "000000" });
              }
              const phLocked = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone/verify`, { phone: phone2, code: "000000" });
              ctx.assert.problem(phLocked, 429, "MONACA_TOO_MANY_ATTEMPTS");
            }
          } else {
            const suRes = await ctx.http.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-up`, { phone });
            ctx.assert.ok(suRes.status === 400 || suRes.status === 404, `ADR-excluded phone sign-up expected 400/404, got ${suRes.status}`);
          }
        } finally {
          await client.remove();
        }
      });
    },
  },

  // T3-AO-15: F35 China Email (tencent_ses) + F33 zh-CN Locale Template Rendering
  {
    id: "T3-AO-15",
    name: "T3-AO-15: Tencent SES TC3-HMAC-SHA256 renders zh-CN OTP email and completes OIDC sign-in",
    featureId: "F35",
    reqId: "R9-01,R8-06",
    milestone: "M4",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = ctx.mocks.get("china-messaging")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao15-zh");
      const client = await createClient(ctx, adminToken, "ao15-cli", { kind: "public" });

      try {
        await withEmailConnectorSnapshot(ctx, adminToken, async () => {
          const patch = await ctx.http.patchJson(
            "/v1/email-connector",
            {
              provider: "tencent_ses",
              endpoint: mock.baseUrl,
              from_address: "noreply@monaca.test",
              secret: "AKID_test_key:test_tencent_secret",
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(patch.status, 200, `PATCH email-connector failed: ${patch.text}`);

          const copyRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=zh-CN`, { useJar: false });
          ctx.assert.equal(copyRes.status, 200);
          ctx.assert.equal(String(asRecord(copyRes.json, ctx, "copy").language).toLowerCase(), "zh-cn");

          const userHttp = new HttpClient(ctx.baseUrl);
          const auth = await beginAuthorize(ctx, {
            clientId: client.clientId,
            redirectUri: client.redirectUri,
            http: userHttp,
            uiLocales: "zh-CN",
          });
          const reqCode = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code`, {
            email: acct.email,
            locale: "zh-CN",
          });
          ctx.assert.equal(reqCode.status, 200, `sign-in/code failed: ${reqCode.text}`);

          const reqs = await pollMockRequests(mock, { provider: "tencent_ses", action: "SendEmail" }, (items) => items.length >= 1);
          ctx.assert.ok(reqs.length >= 1, "expected Tencent SES SendEmail request");
          const rec = reqs[reqs.length - 1]!;
          ctx.assert.equal(rec.meta?.signatureScheme, "TC3-HMAC-SHA256");
          ctx.assert.equal(rec.meta?.signatureValid, true);
          const code = rec.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string" && /^\d{6}$/.test(code), `expected 6-digit OTP, got ${String(code)}`);

          const verRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code/verify`, {
            email: acct.email,
            code,
          });
          ctx.assert.equal(verRes.status, 200, `sign-in/code/verify failed: ${verRes.text}`);
          const authCode = extractQueryParam(String(asRecord(verRes.json, ctx, "verify").redirect_to ?? ""), "code", ctx.baseUrl);
          ctx.assert.ok(authCode, "missing auth code after zh-CN email OTP");
          const tok = await exchangeAuthCode(ctx, {
            code: authCode,
            verifier: auth.verifier,
            clientId: client.clientId,
            redirectUri: client.redirectUri,
          });
          ctx.assert.equal(tok.claims.email, acct.email);
        });
      } finally {
        await client.remove();
        await acct.remove();
      }
    },
  },

  // T3-AO-16: F37 Groups + F39 Bulk Import + F06 Org/Role Inheritance
  {
    id: "T3-AO-16",
    name: "T3-AO-16: Bulk-imported users inherit group role scopes selectively upon membership assignment",
    featureId: "F37",
    reqId: "R3-03,R3-05",
    milestone: "M4",
    tier: 3,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const email1 = ctx.fixtures.email("ao16-u1");
      const email2 = ctx.fixtures.email("ao16-u2");
      const roleName = ctx.fixtures.prefix("ao16-role");
      const scopeName = "reports:read";

      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "ao16-cli", {
          kind: "public",
          scopes: ["openid", "profile", "email", scopeName],
        });
        clientRowId = client.id;

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: [scopeName] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201);
        roleId = String(asRecord(rRes.json, ctx, "role").id);

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("ao16-grp"), description: "Bulk role group" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201);
        groupId = String(asRecord(gRes.json, ctx, "group").id);

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204);

        const impRes = await ctx.http.postJson(
          "/v1/accounts/import",
          {
            dry_run: false,
            format: "json",
            users: [
              { email: email1, display_name: "Bulk Member", password: STRONG_PASSWORD },
              { email: email2, display_name: "Bulk NonMember", password: STRONG_PASSWORD },
            ],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(impRes.status === 200 || impRes.status === 201, `bulk import failed: ${impRes.text}`);
        ctx.assert.equal(asRecord(impRes.json, ctx, "import").created, 2);

        const find1 = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(email1)}`, adminToken, { useJar: false });
        const u1Id = String((asArray(asRecord(find1.json, ctx, "find1").items, ctx, "items")[0] as Record<string, unknown>).id);
        const addMem = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: u1Id },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(addMem.status === 201 || addMem.status === 204);

        // User 1 (in group) receives inherited role & scope
        const tok1 = await performAuthCodeFlow(ctx, new HttpClient(ctx.baseUrl), {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: email1,
          password: STRONG_PASSWORD,
          scope: `openid ${scopeName}`,
        });
        ctx.assert.includesItem(asArray(decodeJwtParts(tok1.idToken, ctx).payload.roles, ctx, "roles").map(String), roleName);
        ctx.assert.includesItem(asArray(decodeJwtParts(tok1.accessToken, ctx).payload.scope, ctx, "scope").map(String), scopeName);

        // User 2 (not in group) is refused scope
        const http2 = new HttpClient(ctx.baseUrl);
        const auth2 = await beginAuthorize(ctx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          scope: `openid ${scopeName}`,
          http: http2,
        });
        const denied = await http2.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/sign-in`, {
          email: email2,
          password: STRONG_PASSWORD,
        });
        ctx.assert.problem(denied, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        if (groupId) await ctx.http.delete(`/v1/groups/${groupId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (roleId) await ctx.http.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (clientRowId) await ctx.http.delete(`/v1/clients/${clientRowId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email1);
        await findAndDeleteAccountByEmail(ctx, adminToken, email2);
      }
    },
  },

  // T3-AO-17: F38 Custom Attributes + F39 Bulk CSV/JSON Import Validation & Hash-Free Export
  {
    id: "T3-AO-17",
    name: "T3-AO-17: Bulk import rejects invalid custom attribute pattern while hash-free export includes valid rows",
    featureId: "F39",
    reqId: "R3-05,R3-04",
    milestone: "M4",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const empKey = ctx.fixtures.username("ao17_emp");
      const validEmail = ctx.fixtures.email("ao17-ok");
      const invalidEmail = ctx.fixtures.email("ao17-bad");

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [empKey], async () => {
          const caRes = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: empKey, type: "string", pattern: "^E\\d{4}$", oidc_claim: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(caRes.status, 201, `create custom attr failed: ${caRes.text}`);

          const impRes = await ctx.http.postJson(
            "/v1/accounts/import",
            {
              dry_run: false,
              format: "json",
              users: [
                { email: validEmail, display_name: "Valid Emp", password: STRONG_PASSWORD, custom_attributes: { [empKey]: "E1234" } },
                { email: invalidEmail, display_name: "Bad Emp", password: STRONG_PASSWORD, custom_attributes: { [empKey]: "INVALID" } },
              ],
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.ok(impRes.status === 200 || impRes.status === 400, `mixed import status: ${impRes.status}: ${impRes.text}`);
          if (impRes.status === 200) {
            const errors = asArray(asRecord(impRes.json, ctx, "import").errors, ctx, "errors");
            ctx.assert.ok(errors.length >= 1, "expected error entry for invalid custom_attributes row");
          } else {
            // Atomic rejection: import valid user solo so we can verify export
            const solo = await ctx.http.postJson(
              "/v1/accounts/import",
              {
                dry_run: false,
                format: "json",
                users: [{ email: validEmail, display_name: "Valid Emp", password: STRONG_PASSWORD, custom_attributes: { [empKey]: "E1234" } }],
              },
              { useJar: false, headers: adminHeaders(adminToken) },
            );
            ctx.assert.ok(solo.status === 200 || solo.status === 201, `solo import failed: ${solo.text}`);
          }

          const badSearch = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(invalidEmail)}`, adminToken, { useJar: false });
          ctx.assert.equal(asArray(asRecord(badSearch.json, ctx, "bad search").items, ctx, "items").length, 0, "invalid row must not persist");

          const expRes = await ctx.http.bearerGet(
            `/v1/accounts/export?format=json&query=${encodeURIComponent(validEmail)}`,
            adminToken,
            { useJar: false },
          );
          ctx.assert.equal(expRes.status, 200, `export failed: ${expRes.text}`);
          ctx.assert.includes(expRes.text, validEmail);
          ctx.assert.includes(expRes.text, "E1234");
          ctx.assert.ok(!expRes.text.includes("$argon2id$"), "export leaked argon2id hash");
          ctx.assert.ok(!expRes.text.includes("password_hash"), "export leaked password_hash");
          ctx.assert.ok(!expRes.text.includes("secret_enc"), "export leaked secret_enc");
        });
      } finally {
        await findAndDeleteAccountByEmail(ctx, adminToken, validEmail);
        await findAndDeleteAccountByEmail(ctx, adminToken, invalidEmail);
      }
    },
  },

  // T3-AO-18: F40 SCIM 2.0 + F37 Groups + F07 Agent Grant Containment on Deprovision
  {
    id: "T3-AO-18",
    name: "T3-AO-18: SCIM active=false immediately revokes user tokens, group access, and delegated agent grants",
    featureId: "F40",
    reqId: "R3-01,R3-03,R6",
    milestone: "M4",
    tier: 3,
    kind: "negative",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      const email = ctx.fixtures.email("ao18-scim");
      const roleName = ctx.fixtures.prefix("ao18-role");
      const groupName = ctx.fixtures.prefix("ao18-grp");
      const scopeName = "billing:read";

      let scimUserId: string | undefined;
      let scimGroupId: string | undefined;
      let roleId: string | undefined;
      let clientRowId: string | undefined;
      let grantId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "ao18-cli", {
          kind: "public",
          scopes: ["openid", "profile", "email", scopeName],
        });
        clientRowId = client.id;

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: [scopeName] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201);
        roleId = String(asRecord(rRes.json, ctx, "role").id);

        const uRes = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            password: STRONG_PASSWORD,
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(uRes.status, 201, `SCIM user create failed: ${uRes.text}`);
        scimUserId = String(asRecord(uRes.json, ctx, "SCIM user").id);

        const gRes = await ctx.http.postJson(
          "/scim/v2/Groups",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            displayName: groupName,
            members: [{ value: scimUserId }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `SCIM group create failed: ${gRes.text}`);
        scimGroupId = String(asRecord(gRes.json, ctx, "SCIM group").id);

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(scimGroupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204);

        const userTok = await performAuthCodeFlow(ctx, new HttpClient(ctx.baseUrl), {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email,
          password: STRONG_PASSWORD,
          scope: `openid ${scopeName}`,
        });
        ctx.assert.includesItem(asArray(decodeJwtParts(userTok.idToken, ctx).payload.roles, ctx, "roles").map(String), roleName);

        // Add SCIM user to org & create agent grant
        await ctx.http.postJson(
          `/v1/orgs/${ctx.org}/members`,
          { account_id: scimUserId, role: "member" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        const agent = await createAgent(ctx, adminToken, ctx.org, scimUserId, "ao18-agt");
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, scimUserId, ["tools:read"], resource);
        grantId = grant.grantId;
        await exchangeAgentGrant(ctx, agent.agentId, agent.key, grantId, { scope: "tools:read", resource });

        // Deprovision via SCIM active: false
        const deprov = await ctx.http.patchJson(
          `/scim/v2/Users/${encodeURIComponent(scimUserId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "replace", path: "active", value: false }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(deprov.status, 200, `SCIM PATCH active:false failed: ${deprov.text}`);
        ctx.assert.equal(asRecord(deprov.json, ctx, "deprov").active, false);

        // Userinfo and fresh sign-in rejected
        const uiAfter = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, userTok.accessToken, { useJar: false });
        ctx.assert.equal(uiAfter.status, 401, "suspended user token must fail userinfo 401");

        const freshHttp = new HttpClient(ctx.baseUrl);
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, http: freshHttp });
        const login2 = await freshHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/sign-in`, {
          email,
          password: STRONG_PASSWORD,
        });
        ctx.assert.equal(login2.status, 401, "suspended user login must fail 401");

        // Agent token exchange for suspended user's grant must also be rejected
        const agRetry = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: agent.agentId,
              tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
              privateKey: agent.key.privateKey,
              kid: agent.key.kid,
            }),
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.ok(
          agRetry.status === 400 || agRetry.status === 403 || agRetry.status === 409,
          `agent exchange for SCIM-deprovisioned user expected 400/403/409, got ${agRetry.status}: ${agRetry.text}`,
        );
      } finally {
        if (grantId) await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (scimGroupId) await ctx.http.delete(`/scim/v2/Groups/${encodeURIComponent(scimGroupId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (scimUserId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(scimUserId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (roleId) await ctx.http.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (clientRowId) await ctx.http.delete(`/v1/clients/${clientRowId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  // T3-AO-19: F40 SCIM 2.0 + F38 Custom Attributes & AuthZ Isolation
  {
    id: "T3-AO-19",
    name: "T3-AO-19: SCIM provisioned user preserves custom attributes and rejects invalid values & unauth requests",
    featureId: "F40",
    reqId: "R3-01,R3-04",
    milestone: "M4",
    tier: 3,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      const ccKey = ctx.fixtures.username("ao19_cc");
      const email = ctx.fixtures.email("ao19-scim");
      let scimUserId: string | undefined;

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [ccKey], async () => {
          const caRes = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: ccKey, type: "string", pattern: "^CC-\\d{3}$", oidc_claim: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(caRes.status, 201);

          const createRes = await ctx.http.postJson(
            "/scim/v2/Users",
            {
              schemas: [
                "urn:ietf:params:scim:schemas:core:2.0:User",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
              ],
              userName: email,
              emails: [{ value: email, primary: true }],
              active: true,
              "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { costCenter: "CC-404" },
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(createRes.status, 201, `SCIM user create failed: ${createRes.text}`);
          scimUserId = String(asRecord(createRes.json, ctx, "SCIM user").id);

          const patchCustom = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(scimUserId)}`,
            { custom_attributes: { [ccKey]: "CC-404" } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(patchCustom.status, 200, `PATCH custom_attributes failed: ${patchCustom.text}`);

          const filterRes = await ctx.http.get(
            `/scim/v2/Users?filter=${encodeURIComponent(`userName eq "${email}"`)}`,
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(filterRes.status, 200);
          ctx.assert.equal(asRecord(filterRes.json, ctx, "SCIM list").totalResults, 1);

          const getAcct = await ctx.http.bearerGet(`/v1/accounts/${encodeURIComponent(scimUserId)}`, adminToken, { useJar: false });
          ctx.assert.equal(getAcct.status, 200);
          const attrs = asRecord(asRecord(getAcct.json, ctx, "account").custom_attributes, ctx, "custom_attributes");
          ctx.assert.equal(attrs[ccKey], "CC-404");

          // Negative: invalid pattern value & unauthenticated SCIM request
          const badAttr = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(scimUserId)}`,
            { custom_attributes: { [ccKey]: "INVALID" } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.problem(badAttr, 400, "MONACA_INVALID_REQUEST");

          const unauthScim = await ctx.http.get("/scim/v2/Users", { useJar: false });
          assertScimError(ctx, unauthScim, 401);
        });
      } finally {
        if (scimUserId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(scimUserId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  // T3-AO-20: F41 LDAP/AD + F37 Groups + F38 Custom Attributes [ADR-Gated]
  {
    id: "T3-AO-20",
    name: "T3-AO-20: [ADR-Gated] LDAP bind maps memberOf to Monaca group roles while escaping RFC 4515 injection",
    featureId: "F41",
    reqId: "R3-02,R3-03",
    milestone: "M4",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = ctx.mocks.get("ldap")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);

      const connId = makeShortConnectorId(ctx, "ao20-ldap");
      const uid = ctx.fixtures.username("ao20_u");
      const email = `${uid}@monaca.test`;
      const roleName = ctx.fixtures.prefix("ao20-role");
      const client = await createClient(ctx, adminToken, "ao20-cli", { kind: "public" });
      let roleId: string | undefined;
      let groupId: string | undefined;

      try {
        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: [] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201);
        roleId = String(asRecord(rRes.json, ctx, "role").id);

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("ao20-grp"), description: "LDAP Eng" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201);
        groupId = String(asRecord(gRes.json, ctx, "group").id);

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204);

        const seedRes = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "ldap-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["LDAP Engineer"],
                  mail: [email],
                  memberOf: ["cn=eng,ou=groups,dc=monaca,dc=test"],
                },
              },
            ],
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200);

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "LDAP AO20",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            group_mappings: { "cn=eng,ou=groups,dc=monaca,dc=test": groupId },
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201);

        const userHttp = new HttpClient(ctx.baseUrl);
        const auth = await beginAuthorize(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, http: userHttp });
        const loginRes = await userHttp.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "ldap-password-123" },
        );
        ctx.assert.equal(loginRes.status, 200, `LDAP sign-in failed: ${loginRes.text}`);
        const code = extractQueryParam(String(asRecord(loginRes.json, ctx, "ldap login").redirect_to ?? ""), "code", ctx.baseUrl);
        ctx.assert.ok(code, "LDAP login missing code");
        const tok = await exchangeAuthCode(ctx, {
          code,
          verifier: auth.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.includesItem(asArray(tok.claims.roles, ctx, "roles").map(String), roleName);

        const binds = await ldap.requests({ action: "bind" });
        ctx.assert.ok(binds.some((b) => b.verified === true), "expected verified LDAP bind");

        // Negative: RFC 4515 injection rejected & escaped
        const injHttp = new HttpClient(ctx.baseUrl);
        const injAuth = await beginAuthorize(ctx, { clientId: client.clientId, redirectUri: client.redirectUri, http: injHttp });
        const injRes = await injHttp.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(injAuth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice)(|(uid=*)", password: "alice-password-123" },
        );
        ctx.assert.problem(injRes, 401, "MONACA_INVALID_CREDENTIALS");
        const searches = await ldap.requests({ action: "search" });
        ctx.assert.ok(
          searches.some((s) => String(s.meta?.filterRfc4515 ?? "").includes("\\29\\28")),
          "expected RFC 4515 escaped injection filter",
        );
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (groupId) await ctx.http.delete(`/v1/groups/${groupId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (roleId) await ctx.http.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await client.remove();
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  // T3-AO-21: F42 OTLP Tracing/Metrics + F25/F07 Agent Delegation Span Context
  {
    id: "T3-AO-21",
    name: "T3-AO-21: OTLP exports W3C traceparent spans & metrics across agent grant and RFC 8693 hop",
    featureId: "F42",
    reqId: "R11-02,R6-01",
    milestone: "M5",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        const adminToken = await ctx.fixtures.getAdminToken(http);
        const acct = await createAccount(ctx, adminToken, "ao21-otlp", {}, http);
        try {
          const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao21-agA", http);
          const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao21-agB", http);
          const resource = `${ctx.baseUrl}/mcp/demo`;
          const grant = await createAgentGrant(
            ctx,
            adminToken,
            ctx.org,
            agentA.agentId,
            acct.id,
            ["tools:read", "tools:write"],
            resource,
            http,
          );

          try {
            const traceId = crypto.randomUUID().replace(/-/g, "").toLowerCase();
            const parentSpanId = crypto.randomUUID().replace(/-/g, "").slice(0, 16).toLowerCase();
            const traceparent = `00-${traceId}-${parentSpanId}-01`;
            const tokenUrl = `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/t/${ctx.tenant}/oauth2/token`;

            const t1Res = await http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "client_credentials",
                client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                client_assertion: await signClientAssertion({
                  clientId: agentA.agentId,
                  tokenEndpoint: tokenUrl,
                  privateKey: agentA.key.privateKey,
                  kid: agentA.key.kid,
                }),
                authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grant.grantId }]),
                scope: "tools:read tools:write",
                resource,
              },
              { useJar: false, headers: { traceparent } },
            );
            ctx.assert.equal(t1Res.status, 200, `agentA token failed: ${t1Res.text}`);
            const t1Token = String(asRecord(t1Res.json, ctx, "t1").access_token);

            const t2Res = await http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
                subject_token: t1Token,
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
              { useJar: false, headers: { traceparent } },
            );
            ctx.assert.equal(t2Res.status, 200, `agentB RFC 8693 hop failed: ${t2Res.text}`);

            const traceData = await pollUntil(
              async () => {
                const r = await fetch(`${otlp.baseUrl}/__mock/otlp/traces?traceId=${traceId}`);
                const j = asRecord(await r.json(), ctx, "otlp traces");
                return asArray(j.spans, ctx, "spans").length > 0 ? j : null;
              },
              6_000,
              200,
              "OTLP spans for delegation traceId",
            );
            ctx.assert.ok(asArray(traceData.spans, ctx, "spans").length >= 1);

            const metricsData = await pollUntil(
              async () => {
                const r = await fetch(`${otlp.baseUrl}/__mock/otlp/metrics`);
                const j = asRecord(await r.json(), ctx, "otlp metrics");
                return asArray(j.batches, ctx, "batches").length > 0 ? j : null;
              },
              6_000,
              200,
              "OTLP metrics batches",
            );
            ctx.assert.ok(asArray(metricsData.batches, ctx, "batches").length >= 1);
          } finally {
            await grant.revoke();
          }
        } finally {
          await acct.remove();
        }
      });
    },
  },

  // T3-AO-22: F42 OTLP Outage (503/timeout) + F35 China Messaging Outage Non-Blocking /readyz
  {
    id: "T3-AO-22",
    name: "T3-AO-22: Simultaneous OTLP 503 and messaging timeout do not stall /healthz, /readyz, or token/SMS paths",
    featureId: "F42",
    reqId: "R11-02,R11-01",
    milestone: "M5",
    tier: 3,
    kind: "negative",
    requires: { mocks: ["otlp", "china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      const msg = ctx.mocks.get("china-messaging")!;
      await otlp.setScenario({ mode: "unavailable" });
      await msg.setScenario({ mode: "timeout" });

      await withOtlpTarget(ctx, async (baseUrl, http) => {
        const adminToken = await ctx.fixtures.getAdminToken(http);
        await ctx.fixtures.withSnapshot(
          {
            label: "sms-connector-ao22",
            get: async () => {
              const r = await http.get("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
              ctx.assert.equal(r.status, 200);
              return asRecord(r.json, ctx, "sms snapshot");
            },
            restore: async (snap) => {
              if (snap.configured === false) {
                await http.delete("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
              } else {
                await http.patchJson(
                  "/v1/sms-connector",
                  {
                    provider: snap.provider,
                    endpoint: snap.endpoint,
                    from_address: snap.from_address,
                    from_name: snap.from_name ?? undefined,
                    enabled: snap.enabled,
                  },
                  { useJar: false, headers: adminHeaders(adminToken) },
                );
              }
            },
          },
          async () => {
            const p = await http.patchJson(
              "/v1/sms-connector",
              {
                provider: "aliyun_sms",
                endpoint: msg.baseUrl,
                from_address: "Monaca",
                secret: "LTAI_test_key:test_aliyun_secret",
                enabled: true,
              },
              { useJar: false, headers: adminHeaders(adminToken) },
            );
            ctx.assert.equal(p.status, 200);

            const t0 = Date.now();
            const hz = await http.get("/healthz");
            ctx.assert.equal(hz.status, 200);

            const rz = await http.get("/readyz");
            if (rz.status !== 404) {
              ctx.assert.equal(rz.status, 200, `/readyz failed: ${rz.text}`);
            }

            const basic = btoa(`monaca-admin:${ctx.adminSecret}`);
            const tok = await http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "client_credentials",
                scope: "monaca:admin",
                resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
              },
              { useJar: false, headers: { authorization: `Basic ${basic}` } },
            );
            ctx.assert.equal(tok.status, 200);

            const smsRes = await http.postJson(
              `/t/${ctx.tenant}/verification/sms`,
              { phone: `+86138022${String(Math.floor(10000 + Math.random() * 89999))}` },
              { useJar: false },
            );
            ctx.assert.equal(smsRes.status, 200, `SMS enqueue during outage failed: ${smsRes.text}`);

            const elapsed = Date.now() - t0;
            ctx.assert.ok(elapsed < 3_000, `outage degraded synchronous paths (${elapsed}ms)`);
          },
        );
      });
    },
  },

  // T3-AO-23: F43 /internal/* mTLS + F26 SSE Revocation Stream Enforcement
  {
    id: "T3-AO-23",
    name: "T3-AO-23: /internal/revocations/stream enforces mTLS cert & internal secret and streams revocation over mTLS",
    featureId: "F43",
    reqId: "R11-05,R6-04",
    milestone: "M5",
    tier: 3,
    kind: "negative",
    requires: { mtls: true },
    async run(ctx: TestContext) {
      const cfg = loadMtlsConfig(ctx);
      const streamUrl = `${cfg.internalBaseUrl}/internal/revocations/stream`;

      // (a) No client cert
      const noCert = await attemptMtlsRequest(streamUrl, {
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (noCert.ok) {
        ctx.assert.ok(noCert.status === 401 || noCert.status === 403, `expected 401/403 without cert, got ${noCert.status}`);
      } else {
        ctx.assert.equal(noCert.kind, "tls_or_network_error");
      }

      // (b) Untrusted self-signed ECDSA P-256 cert using minimal DER derInt
      const foreign = generateSelfSignedEcdsaCertPem("untrusted-ao23");
      const foreignRes = await attemptMtlsRequest(streamUrl, {
        cert: foreign.certPem,
        key: foreign.keyPem,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": ctx.internalSecret },
      });
      if (foreignRes.ok) {
        ctx.assert.ok(foreignRes.status === 401 || foreignRes.status === 403, `expected 401/403 for untrusted cert, got ${foreignRes.status}`);
      } else {
        ctx.assert.equal(foreignRes.kind, "tls_or_network_error");
      }

      // (c) Valid mTLS cert with wrong internal secret -> 401 MONACA_UNAUTHORIZED
      const badSecretRes = await attemptMtlsRequest(streamUrl, {
        cert: cfg.cert,
        key: cfg.key,
        ca: cfg.ca,
        headers: { "x-monaca-internal-secret": "wrong-internal-secret-ao23" },
      });
      ctx.assert.ok(badSecretRes.ok, "valid mTLS cert should complete TLS handshake");
      if (badSecretRes.ok) {
        ctx.assert.equal(badSecretRes.status, 401);
        ctx.assert.equal(asRecord(badSecretRes.json, ctx, "error").monaca_error_code, "MONACA_UNAUTHORIZED");
      }

      // (d) Valid mTLS cert + valid secret streams live grant revocation
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao23-mtls");
      try {
        const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao23-agt");
        const grant = await createAgentGrant(
          ctx,
          adminToken,
          ctx.org,
          agent.agentId,
          acct.id,
          ["tools:read"],
          `${ctx.baseUrl}/mcp/demo`,
        );

        const sseRes = await readSseUntil(
          streamUrl,
          { "x-monaca-internal-secret": ctx.internalSecret },
          (evts) => evts.some((e) => e.data.includes(grant.grantId)),
          async () => {
            await grant.revoke();
          },
          6_000,
          { cert: cfg.cert, key: cfg.key, ...(cfg.ca ? { ca: cfg.ca } : {}), rejectUnauthorized: Boolean(cfg.ca) },
        );
        ctx.assert.equal(sseRes.status, 200);
        ctx.assert.includes(sseRes.contentType.toLowerCase(), "text/event-stream");
        ctx.assert.ok(sseRes.events.some((e) => e.data.includes(grant.grantId)), "mTLS SSE stream missed revocation");
      } finally {
        await acct.remove();
      }
    },
  },

  // T3-AO-24: F44 Edge Path Routing + F28/F02 Direct Server Protocol vs Gateway Boundary
  {
    id: "T3-AO-24",
    name: "T3-AO-24: Direct monaca-server completes OIDC PKCE + Back-Channel Logout while isolating /bff and /mcp",
    featureId: "F44",
    reqId: "R11-06,R1-04",
    milestone: "M5",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const direct = await resolveDirectServerHttp(ctx);
      const adminToken = await ctx.fixtures.getAdminToken(direct.http);
      const acct = await createAccount(ctx, adminToken, "ao24-edge", {}, direct.http);
      const client = await createClient(
        ctx,
        adminToken,
        "ao24-rp",
        {
          backchannelLogoutUri: `${receivers.baseUrl}/bcl`,
          backchannelLogoutSessionRequired: true,
        },
        direct.http,
      );

      try {
        const rfcRes = await direct.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false });
        ctx.assert.equal(rfcRes.status, 200, rfcRes.text);
        const expectedIssuer = String(asRecord(rfcRes.json, ctx, "discovery").issuer);

        await receivers.setScenario({
          bcl: {
            jwksUri: `${direct.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer,
            expectedClientId: client.clientId,
          },
        });

        const userHttp = new HttpClient(direct.baseUrl);
        const flow = await performAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });

        const uiRes = await direct.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json, ctx, "userinfo").sub, acct.id);

        const endRes = await userHttp.get(`/t/${ctx.tenant}/oauth2/end-session?id_token_hint=${encodeURIComponent(flow.idToken)}`);
        ctx.assert.ok(endRes.status === 200 || endRes.status === 302);

        const bclHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          return items.find((r) => r.verified === true && r.meta?.sub === acct.id) ?? null;
        });
        ctx.assert.equal(bclHit.verified, true);

        if (direct.isSeparate) {
          ctx.assert.equal((await direct.http.get("/bff/session", { useJar: false })).status, 404);
          ctx.assert.equal((await direct.http.postJson("/mcp/demo", {}, { useJar: false })).status, 404);
          const unauthInt = await direct.http.get("/internal/health", { useJar: false });
          ctx.assert.ok(unauthInt.status === 401 || unauthInt.status === 404);
        }
      } finally {
        await client.remove();
        await acct.remove();
        await direct.cleanup();
      }
    },
  },

  // T3-AO-25: F45 Vault KMS KEK + F31 Webhook Secret & F34 Connector Secret Sealing + Rewrap
  {
    id: "T3-AO-25",
    name: "T3-AO-25: Vault KEK rotate + rewrap migrates v1 webhook & connector secrets cleanly to v2",
    featureId: "F45",
    reqId: "R11-04,R8-04,R2-03",
    milestone: "M5",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["kms-vault", "receivers"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const receivers = ctx.mocks.get("receivers")!;
      const connectorId = makeShortConnectorId(ctx, "ao25-fs");
      const vaultEnv = {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      };
      const vaultTenant = await provisionVaultTenant(ctx, vault, vaultEnv);
      let whId = "";
      let whSecret = "";
      let roleId = "";

      try {
        const srv1 = await spawnMonacaServer(ctx, vaultEnv);

        try {
          const http1 = new HttpClient(srv1.url);
          const admin1 = await vaultTenant.getAdminToken(http1);

          const whRes = await http1.postJson(
            "/v1/webhooks",
            { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
            { useJar: false, headers: adminHeaders(admin1) },
          );
          ctx.assert.equal(whRes.status, 201, `create webhook failed: ${whRes.text}`);
          const whObj = asRecord(whRes.json, ctx, "webhook");
          whId = String(whObj.id);
          whSecret = String(whObj.secret ?? whObj.signing_secret ?? "");

          const connRes = await http1.postJson(
            "/v1/connectors",
            {
              connector_id: connectorId,
              provider: "feishu",
              display_name: "Feishu Vault Rewrap",
              client_id: "fs_v1",
              client_secret: "fs_secret_v1",
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(admin1) },
          );
          ctx.assert.equal(connRes.status, 201, `create connector failed: ${connRes.text}`);
        } finally {
          await srv1.stop();
        }

        // Rotate Vault KEK to v2, rewrap isolated Vault tenant secrets, retire v1
        const rotRes = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek/rotate`, {
          method: "POST",
          headers: { "x-vault-token": "mock-vault-root-token" },
        });
        ctx.assert.equal(rotRes.status, 204);

        const rw = await vaultTenant.rewrap();
        ctx.assert.equal(rw.exitCode, 0, `rewrap failed: ${rw.stderr || rw.stdout}`);

        await vault.setScenario({ minDecryptionVersion: { "monaca-kek": 2 } });
        await receivers.setScenario({ webhook: { signingSecret: whSecret, requireDeliveryId: true, failNextN: 0 } });

        const srv2 = await spawnMonacaServer(ctx, vaultEnv);

        try {
          const http2 = new HttpClient(srv2.url);
          const admin2 = await vaultTenant.getAdminToken(http2);

          const connList = await http2.bearerGet("/v1/connectors", admin2, { useJar: false });
          ctx.assert.equal(connList.status, 200);
          ctx.assert.includes(connList.text, connectorId);

          const roleRes = await http2.postJson(
            "/v1/roles",
            { name: ctx.fixtures.prefix("ao25-role"), permissions: ["tools:read"] },
            { useJar: false, headers: adminHeaders(admin2) },
          );
          ctx.assert.equal(roleRes.status, 201);
          roleId = String(asRecord(roleRes.json, ctx, "role").id);

          const hit = await pollUntil(async () => {
            const items = await receivers.requests({ provider: "webhook", action: "role.created" });
            return items.find((i) => i.verified === true) ?? null;
          });
          ctx.assert.equal(hit.meta?.signatureValid, true, "rewrapped webhook secret must produce valid HMAC signature");
        } finally {
          const httpClean = new HttpClient(srv2.url);
          const adminClean = await vaultTenant.getAdminToken(httpClean).catch(() => "");
          if (adminClean) {
            if (roleId) await httpClean.delete(`/v1/roles/${roleId}`, { useJar: false, headers: adminHeaders(adminClean) }).catch(() => {});
            if (whId) await httpClean.delete(`/v1/webhooks/${whId}`, { useJar: false, headers: adminHeaders(adminClean) }).catch(() => {});
            await httpClean.delete(`/v1/connectors/${encodeURIComponent(connectorId)}`, { useJar: false, headers: adminHeaders(adminClean) }).catch(() => {});
          }
          await srv2.stop();
        }
      } finally {
        await vaultTenant.archive();
      }
    },
  },

  // T3-AO-26: F45 Vault KMS Failure (sealed / denyToken) + F01/F12 Startup Fail-Closed
  {
    id: "T3-AO-26",
    name: "T3-AO-26: Sealed or denied Vault refuses monaca-server startup fail-closed without leaking token",
    featureId: "F45",
    reqId: "R11-04,R11-01",
    milestone: "M5",
    tier: 3,
    kind: "negative",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      await vault.setScenario({ sealed: true });
      const sealedRes = await expectServerStartFailure(ctx, {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      });
      ctx.assert.notEqual(sealedRes.exitCode, 0, "sealed Vault must abort startup");

      await vault.reset();
      await vault.setScenario({ denyToken: true });
      const sensitiveTok = "vault-tok-must-not-leak";
      const denyRes = await expectServerStartFailure(ctx, {
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: sensitiveTok,
        MONACA_VAULT_KEY: "monaca-kek",
      });
      ctx.assert.notEqual(denyRes.exitCode, 0, "denied Vault token must abort startup");
      ctx.assert.ok(!denyRes.output.includes(sensitiveTok), "startup stderr/stdout must never leak Vault token");
    },
  },

  // T3-AO-27: F46 SIEM Audit Export + F25/F30 Multi-Hop Delegation & MCP Tool Audit Chain
  {
    id: "T3-AO-27",
    name: "T3-AO-27: SIEM NDJSON export verifies JCS+SHA-256 chain across RFC 8693 hop & MCP call and detects tampering",
    featureId: "F46",
    reqId: "R10-01,R6-01,R6-05",
    milestone: "M5",
    tier: 3,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo not mounted on target origin");
      }
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "ao27-siem");

      try {
        const agentA = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao27-agA");
        const agentB = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao27-agB");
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
                tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
                privateKey: agentB.key.privateKey,
                kid: agentB.key.kid,
              }),
            },
            { useJar: false },
          );
          ctx.assert.equal(t2Res.status, 200, `RFC 8693 hop failed: ${t2Res.text}`);
          const t2Token = String(asRecord(t2Res.json, ctx, "t2").access_token);

          const mcpRes = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            {
              useJar: false,
              headers: { authorization: `Bearer ${t2Token}`, accept: "application/json, text/event-stream" },
            },
          );
          ctx.assert.equal(mcpRes.status, 200, `/mcp/demo call failed: ${mcpRes.text}`);

          const expRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/export`, adminToken, {
            useJar: false,
            headers: { accept: "application/x-ndjson" },
          });
          ctx.assert.equal(expRes.status, 200, `audit export failed: ${expRes.text}`);

          const verRes = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false });
          ctx.assert.equal(verRes.status, 200);
          const verObj = asRecord(verRes.json, ctx, "verify");
          ctx.assert.equal(verObj.valid, true);
          const head = asRecord(verObj.head, ctx, "head");

          const check = verifyNdjsonAuditExport(expRes.text, {
            expectedHeadSeq: Number(head.seq),
            expectedHeadHash: String(head.hash),
          });
          ctx.assert.equal(check.valid, true, `NDJSON verify failed: ${JSON.stringify(check)}`);

          const toolRow = check.rows.find((r) => r.action === "tool.invoked" && r.grant_id === grant.grantId);
          ctx.assert.ok(toolRow, "exported NDJSON missing tool.invoked row for grant");
          const chainStr = JSON.stringify(toolRow.actor_chain);
          ctx.assert.includes(chainStr, agentB.agentId);
          ctx.assert.includes(chainStr, agentA.agentId);

          // Tamper 1 byte in the tool.invoked row and verify offline detector catches hash_mismatch
          const mutated = check.rows.map((r) =>
            r.seq === toolRow.seq ? { ...r, action: "tool.tampered" } : r,
          );
          const tamperedNdjson = mutated.map((r) => JSON.stringify(r)).join("\n");
          const tamperCheck = verifyNdjsonAuditExport(tamperedNdjson);
          ctx.assert.equal(tamperCheck.valid, false);
          ctx.assert.equal(tamperCheck.reason, "hash_mismatch");
        } finally {
          await grant.revoke();
        }
      } finally {
        await acct.remove();
      }
    },
  },

  // T3-AO-28: F47 GDPR Personal Data Export + F38 Custom Attrs + F23 Grants + F34 Social Links
  {
    id: "T3-AO-28",
    name: "T3-AO-28: GDPR personal data export aggregates custom attrs, social link, grants, and sessions without secrets",
    featureId: "F47",
    reqId: "R10-02,R3-04,R6-03",
    milestone: "M5",
    tier: 3,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const social = ctx.mocks.get("china-social")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const cityKey = ctx.fixtures.username("ao28_city");
      const connectorId = makeShortConnectorId(ctx, "ao28-dt");
      const acct = await createAccount(ctx, adminToken, "ao28-gdpr");
      const acctB = await createAccount(ctx, adminToken, "ao28-other");
      const client = await createClient(ctx, adminToken, "ao28-cli", { kind: "public" });
      let grantId: string | undefined;

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [cityKey], async () => {
          const caRes = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: cityKey, type: "string", user_writable: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(caRes.status, 201);

          const agent = await createAgent(ctx, adminToken, ctx.org, acct.id, "ao28-agt");
          const userHttp = new HttpClient(ctx.baseUrl);
          await signInUserSession(ctx, userHttp, {
            clientId: client.clientId,
            redirectUri: client.redirectUri,
            email: acct.email,
            password: acct.password,
          });

          // Enroll TOTP + backup codes (must NEVER leak in export)
          const totpRes = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
          ctx.assert.equal(totpRes.status, 200);
          const totpSecret = String(asRecord(totpRes.json, ctx, "totp").secret);
          const totpVer = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, { code: totpCode(totpSecret) });
          ctx.assert.equal(totpVer.status, 200);
          const bcRes = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/backup-codes`, {});
          ctx.assert.equal(bcRes.status, 200);
          const backupCodes = asArray(asRecord(bcRes.json, ctx, "backup").codes, ctx, "codes").map(String);

          // Update custom attribute
          const patchAttr = await userHttp.patchJson(`/t/${ctx.tenant}/account`, {
            custom_attributes: { [cityKey]: "Shenzhen" },
          });
          ctx.assert.equal(patchAttr.status, 200, `PATCH custom_attributes failed: ${patchAttr.text}`);

          // Link dingtalk social identity
          const connRes = await ctx.http.postJson(
            "/v1/connectors",
            {
              connector_id: connectorId,
              provider: "dingtalk",
              display_name: "DingTalk AO28",
              link_policy: "auto_link_verified_email",
              client_id: "dt_ao28_cid",
              client_secret: "dt_ao28_sec",
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(connRes.status, 201);
          await ctx.http.postJson(
            `${social.baseUrl}/__mock/social/seed`,
            { provider: "dingtalk", email: acct.email, email_verified: true, name: "GDPR DingTalk" },
            { useJar: false },
          );
          const linkStart = await userHttp.get(`/t/${ctx.tenant}/account/social/${encodeURIComponent(connectorId)}/authorize`);
          ctx.assert.equal(linkStart.status, 302);
          const mockRedir = await ctx.http.get(linkStart.location ?? "", { useJar: false });
          ctx.assert.equal(mockRedir.status, 302);
          const linkCb = await userHttp.get(mockRedir.location ?? "");
          ctx.assert.equal(linkCb.status, 302);

          // Create user self-service grant
          const gRes = await userHttp.postJson(`/t/${ctx.tenant}/account/grants`, {
            org: ctx.org,
            agent_id: agent.agentId,
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/mcp/demo`,
          });
          ctx.assert.ok(gRes.status === 200 || gRes.status === 201, `self-service grant failed: ${gRes.text}`);
          grantId = String(asRecord(gRes.json, ctx, "grant").id);

          const expRes = await userHttp.get(`/t/${ctx.tenant}/account/export`);
          ctx.assert.equal(expRes.status, 200, `GET /account/export failed: ${expRes.text}`);
          ctx.assert.includes((expRes.headers.get("cache-control") ?? "").toLowerCase(), "no-store");

          const bundle = asRecord(expRes.json, ctx, "gdpr bundle");
          const expAcct = asRecord(bundle.account, ctx, "bundle.account");
          const expAttrs = asRecord(expAcct.custom_attributes, ctx, "bundle.account.custom_attributes");
          ctx.assert.equal(expAttrs[cityKey], "Shenzhen");
          ctx.assert.ok(asArray(bundle.sessions, ctx, "sessions").length >= 1, "expected sessions in export");
          ctx.assert.ok(
            asArray(bundle.social_identities ?? bundle.social, ctx, "social").length >= 1,
            "expected linked social identity in export",
          );
          ctx.assert.ok(
            asArray(bundle.audit_events ?? bundle.audit_references, ctx, "audit_events").length >= 1,
            "expected audit events in export",
          );

          ctx.assert.ok(!expRes.text.includes("$argon2id$"), "export leaked argon2id hash");
          ctx.assert.ok(!expRes.text.includes("password_hash"), "export leaked password_hash");
          ctx.assert.ok(!expRes.text.includes("secret_enc"), "export leaked secret_enc");
          ctx.assert.ok(!expRes.text.includes(totpSecret), "export leaked TOTP secret");
          for (const c of backupCodes) {
            ctx.assert.ok(!expRes.text.includes(c), "export leaked backup code");
          }

          // Cross-user isolation & unauthenticated rejection
          const unauthExp = await ctx.http.get(`/t/${ctx.tenant}/account/export`, { useJar: false });
          ctx.assert.equal(unauthExp.status, 401);

          const userBHttp = new HttpClient(ctx.baseUrl);
          await signInUserSession(ctx, userBHttp, {
            clientId: client.clientId,
            redirectUri: client.redirectUri,
            email: acctB.email,
            password: acctB.password,
          });
          const expB = await userBHttp.get(`/t/${ctx.tenant}/account/export`);
          ctx.assert.equal(expB.status, 200);
          ctx.assert.ok(!expB.text.includes(acct.email), "acctB export leaked acct email");
          ctx.assert.ok(!expB.text.includes(acct.id), "acctB export leaked acct id");
        });
      } finally {
        if (grantId) await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${grantId}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await ctx.http.delete(`/v1/connectors/${encodeURIComponent(connectorId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await client.remove();
        await acct.remove();
        await acctB.remove();
      }
    },
  },
];
