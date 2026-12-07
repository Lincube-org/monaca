import { createLocalJWKSet, decodeProtectedHeader, jwtVerify, SignJWT, type JWK } from "jose";
import { probeServerCapabilities } from "../../lib/capabilities.ts";
import {
  base64UrlDecode,
  buildDpopProof,
  buildSamlIdpMetadata,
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
    { email, display_name: `Scenario ${label}`, password },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(res.status, 201, `POST /v1/accounts (${label}) failed: ${res.text}`);
  const id = asStr(asRecord(res.json, ctx, "account").id, ctx, "account id");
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
      name: `Scenario ${label}`,
      kind: opts.kind ?? "confidential",
      redirect_uris: opts.redirectUris ?? [redirectUri],
      post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [postLogoutRedirectUri],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access", "tools:read", "tools:write"],
      ...(opts.backchannelLogoutUri ? { backchannel_logout_uri: opts.backchannelLogoutUri } : {}),
      ...(opts.backchannelLogoutSessionRequired !== undefined
        ? { backchannel_logout_session_required: opts.backchannelLogoutSessionRequired }
        : {}),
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
  const id = asStr(asRecord(res.json, ctx, "created org").id, ctx, "org id");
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
    { name: ctx.fixtures.prefix(label), description: `Scenario agent ${label}`, owner_account_id: ownerAccountId },
    { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
  );
  ctx.assert.equal(agentRes.status, 201, `createAgent failed: ${agentRes.text}`);
  const agentId = asStr(asRecord(agentRes.json, ctx, "agent").id, ctx, "agent id");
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
  const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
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
  return asRecord(res.json, ctx, "agent token");
}

function extractInteractionId(location: string | null, ctx: TestContext): string {
  ctx.assert.ok(location, "authorize redirect must include Location");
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
    rememberDevice?: boolean;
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
        ...(opts.rememberDevice ? { remember_device: true } : {}),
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

  const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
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
  return {
    accessToken: asStr(tokenBody.access_token, ctx, "access_token"),
    idToken: asStr(tokenBody.id_token, ctx, "id_token"),
    refreshToken: typeof tokenBody.refresh_token === "string" ? tokenBody.refresh_token : undefined,
    tokenResponse: tokenBody,
  };
}

async function signInSessionCookie(
  ctx: TestContext,
  clientHttp: HttpClient,
  opts: { clientId: string; redirectUri: string; email: string; password: string },
): Promise<void> {
  const pkce = generatePkce();
  const authRes = await clientHttp.get(
    `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: opts.clientId,
      redirect_uri: opts.redirectUri,
      scope: "openid profile email",
      state: crypto.randomUUID(),
      code_challenge: pkce.challenge,
      code_challenge_method: pkce.method,
      organization: ctx.org,
    }).toString()}`,
  );
  ctx.assert.equal(authRes.status, 302, `authorize failed: ${authRes.text}`);
  const iid = extractInteractionId(authRes.location, ctx);
  const signInRes = await clientHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
    email: opts.email,
    password: opts.password,
  });
  ctx.assert.equal(signInRes.status, 200, `sign-in failed: ${signInRes.text}`);
  ctx.assert.ok(clientHttp.jar.getCookie("monaca_session"), "expected monaca_session cookie");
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

// ---------------------------------------------------------------------------
// Tier 4 Real-World Application Scenarios (T4-S01 .. T4-S12)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // Scenario 1: SaaS Customer Onboarding (F01, F02, F16, F11)
  {
    id: "T4-S01",
    name: "Scenario 1: SaaS Customer Onboarding (DCR -> PKCE + PAR -> UserInfo -> Refresh -> End-Session)",
    featureId: "F16",
    reqId: "R1-01, R1-03, R1",
    milestone: "M2",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const [oidcRes, rfcRes] = await Promise.all([
        ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false }),
        ctx.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false }),
      ]);
      ctx.assert.equal(oidcRes.status, 200);
      ctx.assert.equal(rfcRes.status, 200);
      ctx.assert.equal(oidcRes.text, rfcRes.text, "OIDC and RFC 8414 discovery must be byte-identical");
      const doc = asRecord(oidcRes.json, ctx, "discovery");
      ctx.assert.equal(doc.frontchannel_logout_supported, false);
      ctx.assert.equal(doc.registration_endpoint, `${tenantIssuer(ctx)}/oauth2/register`);

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s01");
      const redirectUri = `https://saas-${crypto.randomUUID().slice(0, 8)}.e2e.test/cb`;
      const postLogoutUri = `https://saas-${crypto.randomUUID().slice(0, 8)}.e2e.test/logged-out`;

      const regRes = await ctx.http.postJson(
        `/t/${ctx.tenant}/oauth2/register`,
        {
          client_name: "SaaS Tenant RP",
          redirect_uris: [redirectUri],
          post_logout_redirect_uris: [postLogoutUri],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "client_secret_basic",
          scope: "openid profile email offline_access",
        },
        { useJar: false },
      );
      ctx.assert.equal(regRes.status, 201, `DCR register failed: ${regRes.text}`);
      const regBody = asRecord(regRes.json, ctx, "dcr");
      const clientId = asStr(regBody.client_id, ctx, "client_id");
      const deleteId = typeof regBody.id === "string" && regBody.id.length > 0 ? regBody.id : clientId;
      const clientSecret = asStr(regBody.client_secret, ctx, "client_secret");
      const cleanupClient = async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/clients/${encodeURIComponent(deleteId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      };
      ctx.fixtures.registerCleanup(`delete s01 client ${deleteId}`, cleanupClient);

      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const pkce = generatePkce();
        const state = crypto.randomUUID();
        const nonce = crypto.randomUUID();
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
        ctx.assert.equal(parRes.status, 201);
        const requestUri = asStr(asRecord(parRes.json, ctx, "par").request_uri, ctx, "request_uri");

        const authUrl = `/t/${ctx.tenant}/oauth2/authorize?client_id=${encodeURIComponent(clientId)}&request_uri=${encodeURIComponent(requestUri)}`;
        const authRes = await userHttp.get(authUrl);
        ctx.assert.equal(authRes.status, 302);
        const iid = extractInteractionId(authRes.location, ctx);

        // Negative check: replaying single-use request_uri fails cleanly
        const replayPar = await userHttp.get(authUrl);
        if (replayPar.status === 302) {
          ctx.assert.equal(new URL(replayPar.location!, ctx.baseUrl).searchParams.get("error"), "invalid_request");
        } else {
          ctx.assert.problem(replayPar, 400, "MONACA_INVALID_REQUEST");
        }

        const signInRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
          email: account.email,
          password: account.password,
        });
        ctx.assert.equal(signInRes.status, 200);
        const code = new URL(asStr(asRecord(signInRes.json, ctx, "signIn").redirect_to, ctx, "redirect_to")).searchParams.get("code");
        ctx.assert.ok(code, "expected auth code");

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: pkce.verifier },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(tokRes.status, 200);
        const tokBody = asRecord(tokRes.json, ctx, "token");
        const accessToken = asStr(tokBody.access_token, ctx, "access_token");
        const idToken = asStr(tokBody.id_token, ctx, "id_token");
        const refreshToken = asStr(tokBody.refresh_token, ctx, "refresh_token");

        const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksRes.status, 200);
        const jwkSet = createLocalJWKSet(jwksRes.json as { keys: JWK[] });
        const verifiedId = await jwtVerify(idToken, jwkSet, { issuer: tenantIssuer(ctx), audience: clientId });
        ctx.assert.equal(verifiedId.payload.sub, account.id);
        ctx.assert.equal(verifiedId.payload.nonce, nonce);

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200);
        ctx.assert.equal(asRecord(uiRes.json, ctx, "userinfo").email, account.email);

        // Rotate refresh token
        const rotRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.equal(rotRes.status, 200);
        const rotBody = asRecord(rotRes.json, ctx, "rotated");
        const newAccess = asStr(rotBody.access_token, ctx, "new access_token");
        const newRefresh = asStr(rotBody.refresh_token, ctx, "new refresh_token");
        ctx.assert.notEqual(newRefresh, refreshToken);

        const uiAfter = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, newAccess, { useJar: false });
        ctx.assert.equal(uiAfter.status, 200);

        // Negative check: replaying old refresh_token revokes family
        const replayRef = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          { grant_type: "refresh_token", refresh_token: refreshToken },
          { useJar: false, headers: { authorization: basic } },
        );
        ctx.assert.tokenError(replayRef, 400, "invalid_grant");

        // End-session redirect
        const endState = "s01-logout";
        const endRes = await userHttp.postForm(`/t/${ctx.tenant}/oauth2/end-session`, {
          id_token_hint: idToken,
          post_logout_redirect_uri: postLogoutUri,
          state: endState,
        });
        ctx.assert.equal(endRes.status, 302);
        ctx.assert.ok(!endRes.text.includes("<iframe"), "end-session must not render iframe");
        const endLoc = new URL(endRes.location!);
        ctx.assert.equal(`${endLoc.origin}${endLoc.pathname}`, postLogoutUri);
        ctx.assert.equal(endLoc.searchParams.get("state"), endState);
      } finally {
        await cleanupClient();
        await account.remove();
      }
    },
  },

  // Scenario 2: High-Assurance Financial Login (F04, F05, F18, F29)
  {
    id: "T4-S02",
    name: "Scenario 2: High-Assurance Financial Login (Password -> Step-Up acr_values -> TOTP MFA -> Trusted Device -> Idle Expiry)",
    featureId: "F29",
    reqId: "R1-05, R2-01, R2",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s02");
      const client = await createTempClient(ctx, adminToken, "s02", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "s02 sie idle timeout",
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
              { session_idle_timeout_secs: 3 },
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            );
            ctx.assert.equal(patchRes.status, 200);

            const bronze = await performAuthCodeFlow(ctx, userHttp, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              email: account.email,
              password: account.password,
            });
            const bronzeId = decodeJwtParts(bronze.idToken, ctx).payload;
            ctx.assert.equal(bronzeId.acr, "urn:monaca:bronze");
            ctx.assert.includesItem(asArray(bronzeId.amr, ctx, "bronze amr"), "pwd");

            // Enroll TOTP
            const initTotp = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
            ctx.assert.equal(initTotp.status, 200);
            const totpSecret = asStr(asRecord(initTotp.json, ctx, "totp").secret, ctx, "totp secret");
            const verTotp = await userHttp.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
              code: totpCode(totpSecret),
            });
            ctx.assert.equal(verTotp.status, 200);

            // Step-up to silver with remember_device
            const pkceStep = generatePkce();
            const stepAuth = await userHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid profile offline_access",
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
              code: totpCode(totpSecret),
              factor: "totp",
              remember_device: true,
            });
            if (mfaRes.status !== 200) {
              await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
                email: account.email,
                password: account.password,
              });
              mfaRes = await userHttp.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/mfa/verify`, {
                code: totpCode(totpSecret),
                factor: "totp",
                remember_device: true,
              });
            }
            ctx.assert.equal(mfaRes.status, 200, `step-up MFA failed: ${mfaRes.text}`);
            const stepCode = new URL(asStr(asRecord(mfaRes.json, ctx, "mfa").redirect_to, ctx, "redirect_to")).searchParams.get("code");
            ctx.assert.ok(stepCode);

            const silverTokRes = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "authorization_code",
                code: stepCode,
                redirect_uri: client.redirectUri,
                code_verifier: pkceStep.verifier,
                client_id: client.clientId,
              },
              { useJar: false },
            );
            ctx.assert.equal(silverTokRes.status, 200);
            const silverTok = asRecord(silverTokRes.json, ctx, "silverTok");
            const silverRefresh = asStr(silverTok.refresh_token, ctx, "silverRefresh");
            const silverId = decodeJwtParts(asStr(silverTok.id_token, ctx, "silver id_token"), ctx).payload;
            ctx.assert.equal(silverId.acr, "urn:monaca:silver");
            const amr = asArray(silverId.amr, ctx, "silver amr");
            ctx.assert.includesItem(amr, "pwd");
            ctx.assert.includesItem(amr, "otp");

            const devicesRes = await userHttp.get(`/t/${ctx.tenant}/account/mfa/devices`);
            ctx.assert.equal(devicesRes.status, 200);
            ctx.assert.ok(asArray(asRecord(devicesRes.json, ctx, "devices").items, ctx, "items").length >= 1);

            // Silent prompt=none with silver session succeeds
            const pkceSilent = generatePkce();
            const silentRes = await userHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid profile",
                state: crypto.randomUUID(),
                code_challenge: pkceSilent.challenge,
                code_challenge_method: "S256",
                prompt: "none",
                acr_values: "urn:monaca:silver",
                organization: ctx.org,
              }).toString()}`,
            );
            ctx.assert.equal(silentRes.status, 302);
            ctx.assert.ok(new URL(silentRes.location!, ctx.baseUrl).searchParams.has("code"), "silent silver SSO must succeed");

            // Wait past idle timeout -> session + prompt=none + refresh_token all rejected
            await Bun.sleep(3600);
            const expAcc = await userHttp.get(`/t/${ctx.tenant}/account`);
            ctx.assert.problem(expAcc, 401, "MONACA_UNAUTHORIZED");

            const expSilent = await userHttp.get(
              `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
                response_type: "code",
                client_id: client.clientId,
                redirect_uri: client.redirectUri,
                scope: "openid",
                state: crypto.randomUUID(),
                code_challenge: generatePkce().challenge,
                code_challenge_method: "S256",
                prompt: "none",
                acr_values: "urn:monaca:silver",
                organization: ctx.org,
              }).toString()}`,
            );
            ctx.assert.equal(expSilent.status, 302);
            ctx.assert.equal(new URL(expSilent.location!, ctx.baseUrl).searchParams.get("error"), "login_required");

            const expRef = await ctx.http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              { grant_type: "refresh_token", refresh_token: silverRefresh, client_id: client.clientId },
              { useJar: false },
            );
            ctx.assert.tokenError(expRef, 400, "invalid_grant");
          },
        );
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // Scenario 3: AI Coding Assistant CLI (F07, F17, F19)
  {
    id: "T4-S03",
    name: "Scenario 3: AI Coding Assistant CLI (Device Flow RFC 8628 + @monaca/sdk private_key_jwt -> Delegated Token)",
    featureId: "F19",
    reqId: "R1-02, R8-01, R6",
    milestone: "M2",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const signAssertion = ctx.capabilities.sdk.signClientAssertion;
      const exchangeToken = ctx.capabilities.sdk.exchangeAgentToken;
      if (!signAssertion || !exchangeToken) {
        ctx.skip("@monaca/sdk agent helpers (signClientAssertion, exchangeAgentToken) not available");
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s03");
      const cliClient = await createTempClient(ctx, adminToken, "s03-cli", { kind: "public" });
      const devHttp = new HttpClient(ctx.baseUrl);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, account.id, "s03-coder");
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, account.id, ["tools:read"], resource);
        try {
          // Device flow
          const devRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/device_authorization`,
            { client_id: cliClient.clientId, scope: "openid profile" },
            { useJar: false },
          );
          ctx.assert.equal(devRes.status, 200);
          const devBody = asRecord(devRes.json, ctx, "device_authorization");
          const deviceCode = asStr(devBody.device_code, ctx, "device_code");
          const userCode = asStr(devBody.user_code, ctx, "user_code");
          const intervalMs = Math.min(Number(devBody.interval ?? 1), 6) * 1000;

          const pendingRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: deviceCode,
              client_id: cliClient.clientId,
            },
            { useJar: false },
          );
          ctx.assert.tokenError(pendingRes, 400, "authorization_pending");

          await signInSessionCookie(ctx, devHttp, {
            clientId: cliClient.clientId,
            redirectUri: cliClient.redirectUri,
            email: account.email,
            password: account.password,
          });
          let verRes = await devHttp.postJson(`/t/${ctx.tenant}/device/verify`, {
            user_code: userCode,
            decision: "allow",
            approve: true,
          });
          if (verRes.status === 404) {
            verRes = await devHttp.postJson(`/t/${ctx.tenant}/oauth2/device/verify`, {
              user_code: userCode,
              decision: "allow",
              approve: true,
            });
          }
          ctx.assert.ok(verRes.status === 200 || verRes.status === 204);

          await Bun.sleep(intervalMs + 100);
          const devTokRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            {
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: deviceCode,
              client_id: cliClient.clientId,
            },
            { useJar: false },
          );
          ctx.assert.equal(devTokRes.status, 200);
          ctx.assert.equal(decodeJwtParts(asStr(asRecord(devTokRes.json, ctx, "devTok").id_token, ctx, "id_token"), ctx).payload.sub, account.id);

          // Negative check: wrong audience assertion fails 401 invalid_client
          const tokenEndpoint = `${tenantIssuer(ctx)}/oauth2/token`;
          const badAudAssertion = await signAssertion({
            clientId: agent.agentId,
            agentId: agent.agentId,
            tokenEndpoint: `${ctx.baseUrl}/v1`,
            privateKey: agent.key.privateKey,
            kid: agent.key.kid,
          });
          const badAudRes = await ctx.http.postForm(
            tokenEndpoint,
            {
              grant_type: "client_credentials",
              client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: badAudAssertion,
              authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grant.grantId }]),
              scope: "tools:read",
            },
            { useJar: false },
          );
          ctx.assert.tokenError(badAudRes, 401, "invalid_client");

          // Valid SDK exchangeAgentToken
          const agTok = await exchangeToken({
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
          ctx.assert.equal(agTok.expires_in, 300);
          const agClaims = decodeJwtParts(asStr(agTok.access_token, ctx, "agent token"), ctx).payload;
          ctx.assert.equal(agClaims.sub, account.id);
          ctx.assert.equal(asRecord(agClaims.act, ctx, "act").sub, agent.agentId);

          const [audRes, verResAud] = await Promise.all([
            ctx.http.bearerGet(
              `/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grant.grantId)}&action=agent.token.issued`,
              adminToken,
              { useJar: false },
            ),
            ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false }),
          ]);
          ctx.assert.equal(audRes.status, 200);
          ctx.assert.ok(asArray(asRecord(audRes.json, ctx, "audit").items, ctx, "items").length >= 1);
          ctx.assert.equal(verResAud.status, 200);
          ctx.assert.equal(asRecord(verResAud.json, ctx, "verify").valid, true);
        } finally {
          await grant.revoke();
        }
      } finally {
        await cliClient.remove();
        await account.remove();
      }
    },
  },

  // Scenario 4: Multi-Hop Autonomous Agent Workflow (F07, F23, F25, F30)
  {
    id: "T4-S04",
    name: "Scenario 4: Multi-Hop Autonomous Agent Workflow (User Consent -> Agent A -> RFC 8693 Attenuation -> Agent B -> MCP Tool Call)",
    featureId: "F25",
    reqId: "R6-01, R6-03, R6-05",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s04");
      const uiClient = await createTempClient(ctx, adminToken, "s04-ui", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      const resource = `${ctx.baseUrl}/mcp/demo`;
      let grantId: string | undefined;

      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const plannerA = await createAgent(ctx, adminToken, ctx.org, account.id, "s04-plan");
        const executorB = await createAgent(ctx, adminToken, ctx.org, account.id, "s04-exec");

        await signInSessionCookie(ctx, userHttp, {
          clientId: uiClient.clientId,
          redirectUri: uiClient.redirectUri,
          email: account.email,
          password: account.password,
        });
        const consentRes = await userHttp.postJson(`/t/${ctx.tenant}/account/grants`, {
          org: ctx.org,
          agent_id: plannerA.agentId,
          scopes: ["tools:read", "tools:write"],
          resource,
        });
        ctx.assert.ok(consentRes.status === 200 || consentRes.status === 201, `self-consent failed: ${consentRes.text}`);
        grantId = asStr(asRecord(consentRes.json, ctx, "grant").id, ctx, "grantId");

        const tokARes = await exchangeAgentGrant(ctx, plannerA.agentId, plannerA.key, grantId, {
          scope: "tools:read tools:write",
          resource,
        });
        const tokA = asStr(tokARes.access_token, ctx, "tokA");
        const pA = decodeJwtParts(tokA, ctx).payload;

        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
        // Negative check: scope widening blocked
        const widenRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            subject_token: tokA,
            subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
            scope: "tools:read tools:write admin:all",
            resource,
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: await signClientAssertion({
              clientId: executorB.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: executorB.key.privateKey,
              kid: executorB.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.tokenError(widenRes, 400, "invalid_scope");

        // Attenuated RFC 8693 exchange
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
              clientId: executorB.agentId,
              tokenEndpoint: tokenUrl,
              privateKey: executorB.key.privateKey,
              kid: executorB.key.kid,
            }),
          },
          { useJar: false },
        );
        ctx.assert.equal(exRes.status, 200, `RFC 8693 exchange failed: ${exRes.text}`);
        const tokB = asStr(asRecord(exRes.json, ctx, "tokB").access_token, ctx, "tokB");
        const pB = decodeJwtParts(tokB, ctx).payload;
        ctx.assert.equal(asRecord(pB.act, ctx, "actB").sub, executorB.agentId);
        ctx.assert.equal(asRecord(asRecord(pB.act, ctx, "actB").act, ctx, "actA").sub, plannerA.agentId);
        ctx.assert.ok(Number(pB.exp) <= Number(pA.exp));

        const okMcp = await ctx.http.postJson(
          "/mcp/demo",
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
          {
            useJar: false,
            headers: { authorization: `Bearer ${tokB}`, accept: "application/json, text/event-stream" },
          },
        );
        ctx.assert.equal(okMcp.status, 200, `attenuated MCP list_notes failed: ${okMcp.text}`);

        const deniedMcp = await ctx.http.postJson(
          "/mcp/demo",
          { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "delete_note", arguments: { id: "note_welcome" } } },
          {
            useJar: false,
            headers: { authorization: `Bearer ${tokB}`, accept: "application/json, text/event-stream" },
          },
        );
        ctx.assert.problem(deniedMcp, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await uiClient.remove();
        await account.remove();
      }
    },
  },

  // Scenario 5: Human-in-the-Loop Sensitive Action (F08, F24)
  {
    id: "T4-S05",
    name: "Scenario 5: Human-in-the-Loop Sensitive Action (CIBA bc-authorize -> User Approval -> Polled Token -> Audit Chain Verify)",
    featureId: "F24",
    reqId: "R6-02, R7",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s05");
      const client = await createTempClient(ctx, adminToken, "s05", { kind: "public" });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, account.id, "s05-fin");
        const bcUrl = `${tenantIssuer(ctx)}/oauth2/bc-authorize`;
        const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
        const bindingMsg = `Wire $5000 #S05-${crypto.randomUUID().slice(0, 6)}`;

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
            login_hint: account.email,
            scope: "tools:read",
            binding_message: bindingMsg,
            resource: `${ctx.baseUrl}/mcp/demo`,
          },
          { useJar: false },
        );
        ctx.assert.equal(bcRes.status, 200);
        const bcBody = asRecord(bcRes.json, ctx, "bcRes");
        const authReqId = asStr(bcBody.auth_req_id, ctx, "auth_req_id");

        // Negative poll before approval
        const pendRes = await ctx.http.postForm(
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
        ctx.assert.tokenError(pendRes, 400, "authorization_pending");

        // User signs in and approves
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
        ctx.assert.ok(apr && typeof apr.id === "string" && apr.id.startsWith("apr_"));

        const appRes = await userHttp.postJson(`/t/${ctx.tenant}/account/approvals/${apr.id}/approve`, {});
        ctx.assert.equal(appRes.status, 200);

        await Bun.sleep(Math.min(Number(bcBody.interval ?? 1), 2) * 1000 + 100);
        const tokRes = await ctx.http.postForm(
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
        ctx.assert.equal(tokRes.status, 200);
        const tokClaims = decodeJwtParts(asStr(asRecord(tokRes.json, ctx, "tok").access_token, ctx, "access_token"), ctx).payload;
        const grantId = asStr(tokClaims.grant_id, ctx, "grant_id");
        ctx.assert.equal(asRecord(tokClaims.act, ctx, "act").sub, agent.agentId);

        // Negative replay of auth_req_id
        const replayRes = await ctx.http.postForm(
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
        ctx.assert.equal(replayRes.status, 400);
        const rErr = asRecord(replayRes.json, ctx, "replay").error;
        ctx.assert.ok(rErr === "invalid_grant" || rErr === "expired_token", `unexpected replay err: ${String(rErr)}`);

        const [audRes, verRes] = await Promise.all([
          ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit?grant_id=${encodeURIComponent(grantId)}`, adminToken, { useJar: false }),
          ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false }),
        ]);
        ctx.assert.equal(audRes.status, 200);
        ctx.assert.ok(asArray(asRecord(audRes.json, ctx, "audit").items, ctx, "items").length >= 1);
        ctx.assert.equal(verRes.status, 200);
        ctx.assert.equal(asRecord(verRes.json, ctx, "verify").valid, true);
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // Scenario 6: Instant Agent Containment (F09, F26, F30)
  {
    id: "T4-S06",
    name: "Scenario 6: Instant Agent Containment (Live MCP Tool Call -> Grant Revocation -> SSE Push -> Next MCP Call Denied)",
    featureId: "F26",
    reqId: "R6-04, R6-05, R9",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const surface = await probeServerCapabilities(ctx.http, ctx.internalSecret);
      if (!surface.hasMcpDemo) {
        ctx.skip("/mcp/demo is not mounted on target origin");
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s06");
      const resource = `${ctx.baseUrl}/mcp/demo`;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, account.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, account.id, "s06-agt");
        const grant = await createAgentGrant(ctx, adminToken, ctx.org, agent.agentId, account.id, ["tools:read"], resource);
        const tok = await exchangeAgentGrant(ctx, agent.agentId, agent.key, grant.grantId, {
          scope: "tools:read",
          resource,
        });
        const accessToken = asStr(tok.access_token, ctx, "access_token");

        const liveCall = await ctx.http.postJson(
          "/mcp/demo",
          { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "list_notes", arguments: {} } },
          {
            useJar: false,
            headers: { authorization: `Bearer ${accessToken}`, accept: "application/json, text/event-stream" },
          },
        );
        ctx.assert.equal(liveCall.status, 200, `live MCP call failed: ${liveCall.text}`);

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
        ctx.assert.ok(sseRes.events.some((e) => e.data.includes(grant.grantId)), "SSE must emit revoked grantId");

        const deniedMcp = await pollUntil(async () => {
          const res = await ctx.http.postJson(
            "/mcp/demo",
            { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "list_notes", arguments: {} } },
            {
              useJar: false,
              headers: { authorization: `Bearer ${accessToken}`, accept: "application/json, text/event-stream" },
            },
          );
          return res.status === 401 ? res : null;
        }, 6000, 150);
        ctx.assert.bearerChallenge(deniedMcp, 401, "invalid_token");

        if (ctx.capabilities.core.available && ctx.capabilities.core.Verifier && ctx.capabilities.core.hasRevokedGrantsMethod) {
          const jwksRes = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
          ctx.assert.equal(jwksRes.status, 200);
          const verifier = new ctx.capabilities.core.Verifier();
          verifier.setKeys(tenantIssuer(ctx), jwksRes.text);
          verifier.setRevokedGrants!([grant.grantId]);
          await ctx.assert.throwsAsync(async () => {
            verifier.verifyAccessToken(accessToken, { issuer: tenantIssuer(ctx), audience: resource });
          }, "offline Verifier must reject revoked grant");
        }
      } finally {
        await account.remove();
      }
    },
  },

  // Scenario 7: CI/CD Workload Federation (F20, F21, F27)
  {
    id: "T4-S07",
    name: "Scenario 7: CI/CD Workload Federation (External OIDC JWT -> RFC 7523 Exchange -> Cedar Policy-Guarded Resource Call)",
    featureId: "F27",
    reqId: "R4-06, R5-01, R5-02",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const org = await createTempOrg(ctx, adminToken, "s07");
      const account = await createTempAccount(ctx, adminToken, "s07");
      const extKey = await generateEs256KeyPair("s07-gha");
      const jwksServer = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch: () => Response.json({ keys: [extKey.jwkWithKid] }),
      });

      let agentId = "";
      let ruleId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, org.slug, account.id, "owner");
        const agent = await createAgent(ctx, adminToken, org.slug, account.id, "s07-ci");
        agentId = agent.agentId;
        const resource = `${ctx.baseUrl}/mcp/demo`;
        const grant = await createAgentGrant(ctx, adminToken, org.slug, agent.agentId, account.id, ["tools:read"], resource);

        try {
          const extIssuer = `https://gha-${ctx.fixtures.runId}.example.invalid`;
          const tokenUrl = `${tenantIssuer(ctx)}/oauth2/token`;
          const ruleRes = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/agents/${agent.agentId}/federation`,
            {
              issuer: extIssuer,
              jwks_uri: `http://127.0.0.1:${jwksServer.port}/.well-known/jwks.json`,
              audience: tokenUrl,
              subject_pattern: "repo:acme/monaca:*",
              scopes: ["tools:read"],
              resource,
              grant_id: grant.grantId,
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(ruleRes.status, 201, `create federation rule failed: ${ruleRes.text}`);
          ruleId = asStr(asRecord(ruleRes.json, ctx, "rule").id, ctx, "ruleId");

          const policyText = `permit(principal == Agent::"${agent.agentId}", action == Action::"deploy", resource == Resource::"prod_env") when { context.branch == "main" };`;
          const polRes = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies`,
            { cedar_text: policyText },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(polRes.status, 201);
          const polVer = Number(asRecord(polRes.json, ctx, "pol").version);
          const actRes = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/${polVer}/activate`,
            {},
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(actRes.status, 200);

          // Negative check: untrusted fork subject rejected
          const evilJwt = await new SignJWT({ sub: "repo:evil/fork" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);
          const evilRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: evilJwt, resource },
            { useJar: false },
          );
          assertRejectedStatus(ctx, evilRes, [400, 401, 403], "unmatched sub on jwt-bearer");

          // Valid main branch workload JWT
          const okJwt = await new SignJWT({ sub: "repo:acme/monaca:ref:refs/heads/main" })
            .setProtectedHeader({ alg: "ES256", kid: extKey.kid, typ: "JWT" })
            .setIssuer(extIssuer)
            .setAudience(tokenUrl)
            .setIssuedAt()
            .setExpirationTime("2m")
            .setJti(crypto.randomUUID())
            .sign(extKey.privateKey);
          const okRes = await ctx.http.postForm(
            `/t/${ctx.tenant}/oauth2/token`,
            { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: okJwt, resource },
            { useJar: false },
          );
          ctx.assert.equal(okRes.status, 200, `jwt-bearer exchange failed: ${okRes.text}`);
          const accessToken = asStr(asRecord(okRes.json, ctx, "tok").access_token, ctx, "access_token");
          const actSub = asRecord(decodeJwtParts(accessToken, ctx).payload.act, ctx, "act").sub;
          ctx.assert.equal(actSub, agent.agentId);

          // Policy evaluate main -> allow, dev -> deny
          const evalMain = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/evaluate`,
            {
              principal: `Agent::"${agent.agentId}"`,
              action: 'Action::"deploy"',
              resource: 'Resource::"prod_env"',
              context: { branch: "main" },
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(evalMain.status, 200);
          ctx.assert.equal(isCedarAllowed(asRecord(evalMain.json, ctx, "evalMain")), true);

          const evalDev = await ctx.http.postJson(
            `/v1/orgs/${org.slug}/policies/evaluate`,
            {
              principal: `Agent::"${agent.agentId}"`,
              action: 'Action::"deploy"',
              resource: 'Resource::"prod_env"',
              context: { branch: "dev" },
            },
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
          ctx.assert.equal(evalDev.status, 200);
          ctx.assert.equal(isCedarAllowed(asRecord(evalDev.json, ctx, "evalDev")), false);

          if (ctx.capabilities.core.hasAuthorizer && ctx.capabilities.core.Authorizer) {
            const authz = new ctx.capabilities.core.Authorizer();
            authz.setPolicies?.(policyText);
            authz.setEntities?.("[]");
            ctx.assert.equal(
              isCedarAllowed(
                authz.isAuthorized?.(
                  JSON.stringify({
                    principal: `Agent::"${agent.agentId}"`,
                    action: 'Action::"deploy"',
                    resource: 'Resource::"prod_env"',
                    context: { branch: "main" },
                  }),
                ),
              ),
              true,
            );
            ctx.assert.equal(
              isCedarAllowed(
                authz.isAuthorized?.(
                  JSON.stringify({
                    principal: `Agent::"${agent.agentId}"`,
                    action: 'Action::"deploy"',
                    resource: 'Resource::"prod_env"',
                    context: { branch: "dev" },
                  }),
                ),
              ),
              false,
            );
          }
        } finally {
          if (ruleId && agentId) {
            await ctx.http.delete(`/v1/orgs/${org.slug}/agents/${agentId}/federation/${ruleId}`, {
              useJar: false,
              headers: { authorization: `Bearer ${adminToken}` },
            });
          }
          await grant.revoke();
        }
      } finally {
        jwksServer.stop(true);
        await account.remove();
        await org.archive();
      }
    },
  },

  // Scenario 8: Zero-Downtime Key Lifecycle (F01, F02, F15)
  {
    id: "T4-S08",
    name: "Scenario 8: Zero-Downtime Key Lifecycle (ES256 Key Rotation -> Concurrent Old/New Verification -> Overlap Expiry Rejection)",
    featureId: "F15",
    reqId: "R1-06, R1",
    milestone: "M2",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s08");
      const client = await createTempClient(ctx, adminToken, "s08", { kind: "public" });
      const h1 = new HttpClient(ctx.baseUrl);
      const h2 = new HttpClient(ctx.baseUrl);
      try {
        const listBefore = await ctx.http.bearerGet("/v1/signing-keys", adminToken, { useJar: false });
        ctx.assert.equal(listBefore.status, 200);
        const beforeKeys = asArray(asRecord(listBefore.json, ctx, "keys").items ?? listBefore.json, ctx, "key items");
        const activeBefore = beforeKeys.find((k) => {
          const rec = k as Record<string, unknown>;
          return rec.state === "active" || rec.status === "active";
        }) as Record<string, unknown> | undefined;
        ctx.assert.ok(activeBefore, "missing active key");
        const oldKeyId = String(activeBefore.id ?? activeBefore.kid);

        const tokOld = await performAuthCodeFlow(ctx, h1, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const kidOld = asStr(decodeProtectedHeader(tokOld.idToken).kid, ctx, "kidOld");

        const rotRes = await ctx.http.postJson(
          "/v1/signing-keys/rotate",
          { overlap_secs: 1 },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.ok(rotRes.status === 200 || rotRes.status === 201, `rotate failed: ${rotRes.text}`);

        const tokNew = await performAuthCodeFlow(ctx, h2, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
        });
        const kidNew = asStr(decodeProtectedHeader(tokNew.idToken).kid, ctx, "kidNew");
        ctx.assert.notEqual(kidNew, kidOld);

        const jwksOverlap = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwksOverlap.status, 200);
        const jwkSet = createLocalJWKSet(jwksOverlap.json as { keys: JWK[] });
        await jwtVerify(tokOld.idToken, jwkSet, { issuer: tenantIssuer(ctx), audience: client.clientId });
        await jwtVerify(tokNew.idToken, jwkSet, { issuer: tenantIssuer(ctx), audience: client.clientId });

        const [uiOld, uiNew] = await Promise.all([
          ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tokOld.accessToken, { useJar: false }),
          ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tokNew.accessToken, { useJar: false }),
        ]);
        ctx.assert.equal(uiOld.status, 200);
        ctx.assert.equal(uiNew.status, 200);

        await Bun.sleep(1200);
        let jwksAfter = await ctx.http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        let keysAfter = asArray(asRecord(jwksAfter.json, ctx, "jwks").keys, ctx, "keys");
        if (keysAfter.some((k) => (k as Record<string, unknown>).kid === kidOld)) {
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
        ctx.assert.ok(!keysAfter.some((k) => (k as Record<string, unknown>).kid === kidOld), "retired kidOld must be removed from JWKS");

        if (ctx.capabilities.core.available && ctx.capabilities.core.Verifier) {
          const verifier = new ctx.capabilities.core.Verifier();
          verifier.setKeys(tenantIssuer(ctx), jwksAfter.text);
          const err = await ctx.assert.throwsAsync(async () => {
            verifier.verifyAccessToken(tokOld.accessToken, {
              issuer: tenantIssuer(ctx),
              audience: tenantIssuer(ctx),
            });
          }, "retired kidOld token must fail");
          const code = (err as { code?: unknown }).code;
          ctx.assert.ok(
            code === "MONACA_TOKEN_UNKNOWN_KID" || err.message.includes("MONACA_TOKEN_UNKNOWN_KID"),
            `expected MONACA_TOKEN_UNKNOWN_KID, got ${String(code)}`,
          );
          ctx.assert.equal(
            verifier.verifyAccessToken(tokNew.accessToken, {
              issuer: tenantIssuer(ctx),
              audience: tenantIssuer(ctx),
            }).sub,
            account.id,
          );
        }
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // Scenario 9: Sender-Constrained API Access (F02, F03)
  {
    id: "T4-S09",
    name: "Scenario 9: Sender-Constrained API Access (DPoP-Bound Auth Code -> UserInfo -> DPoP Replay Blocked -> Introspect)",
    featureId: "F03",
    reqId: "R1 / M1",
    milestone: "M1",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s09");
      const client = await createTempClient(ctx, adminToken, "s09", { kind: "confidential" });
      const dpopKey1 = await generateEs256KeyPair("s09-k1");
      const dpopKey2 = await generateEs256KeyPair("s09-k2");
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const flow = await performAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email: account.email,
          password: account.password,
          dpopKey: dpopKey1,
          bindDpopJkt: true,
        });
        ctx.assert.equal(flow.tokenResponse.token_type, "DPoP");
        const atCnf = asRecord(decodeJwtParts(flow.accessToken, ctx).payload.cnf, ctx, "cnf");
        ctx.assert.equal(atCnf.jkt, dpopKey1.jkt);

        const uiUrl = `${tenantIssuer(ctx)}/oauth2/userinfo`;
        const proof1 = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey1.privateKey,
          publicJwk: dpopKey1.publicJwk,
          accessToken: flow.accessToken,
        });
        const uiOk = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, proof1, {
          useJar: false,
        });
        ctx.assert.equal(uiOk.status, 200);
        ctx.assert.equal(asRecord(uiOk.json, ctx, "userinfo").sub, account.id);

        // Negative: replay exact proof1
        const replayRes = await ctx.http.dpopRequest("GET", `/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, proof1, {
          useJar: false,
        });
        ctx.assert.bearerChallenge(replayRes, 401, "invalid_dpop_proof");

        // Negative: wrong keypair proof
        const wrongKeyProof = await buildDpopProof({
          method: "GET",
          url: uiUrl,
          privateKey: dpopKey2.privateKey,
          publicJwk: dpopKey2.publicJwk,
          accessToken: flow.accessToken,
        });
        const wrongKeyRes = await ctx.http.dpopRequest(
          "GET",
          `/t/${ctx.tenant}/oauth2/userinfo`,
          flow.accessToken,
          wrongKeyProof,
          { useJar: false },
        );
        ctx.assert.bearerChallenge(wrongKeyRes, 401, "invalid_token");

        // Negative: plain Bearer rejected
        const plainRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, { useJar: false });
        ctx.assert.bearerChallenge(plainRes, 401, "invalid_token");

        // Introspect reports active + cnf.jkt
        const introRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/introspect`,
          { token: flow.accessToken },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.clientSecret!) } },
        );
        ctx.assert.equal(introRes.status, 200);
        const intro = asRecord(introRes.json, ctx, "introspect");
        ctx.assert.equal(intro.active, true);
        ctx.assert.equal(asRecord(intro.cnf, ctx, "intro cnf").jkt, dpopKey1.jkt);
      } finally {
        await client.remove();
        await account.remove();
      }
    },
  },

  // Scenario 10: Multi-Tenant Admin Console Lifecycle (F06, F09, F13)
  {
    id: "T4-S10",
    name: "Scenario 10: Multi-Tenant Admin Console Lifecycle (BFF Login -> Tenant Audit Tab -> Real Resources Grant Creation -> Read-Tier Guard)",
    featureId: "F13",
    reqId: "R7-01, R7-03, R9",
    milestone: "M2",
    tier: 4,
    kind: "positive",
    requires: { gateway: true },
    async run(ctx: TestContext) {
      const loginProbe = await ctx.http.get("/bff/login", { useJar: false });
      if (loginProbe.status === 404) {
        ctx.skip("Origin does not mount /bff/login");
      }
      ctx.assert.equal(loginProbe.status, 302);
      const probeAuthUrl = new URL(loginProbe.location!, ctx.baseUrl);
      const redirectTenant = /^\/t\/([^/]+)\//.exec(probeAuthUrl.pathname)?.[1];
      if (!redirectTenant || redirectTenant !== ctx.tenant) {
        ctx.skip(`Gateway /bff/login targets tenant "${String(redirectTenant)}", isolated run uses "${ctx.tenant}"`);
      }

      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const adminUser = await createTempAccount(ctx, adminToken, "s10-adm");
      const readOnlyUser = await createTempAccount(ctx, adminToken, "s10-ro");
      const writeRoleRes = await ctx.http.postJson(
        "/v1/roles",
        { name: ctx.fixtures.prefix("s10-adm"), permissions: ["management:write"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(writeRoleRes.status, 201);
      const writeRoleId = asStr(asRecord(writeRoleRes.json, ctx, "writeRole").id, ctx, "writeRoleId");

      const roRoleRes = await ctx.http.postJson(
        "/v1/roles",
        { name: ctx.fixtures.prefix("s10-ro"), permissions: ["management:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(roRoleRes.status, 201);
      const roRoleId = asStr(asRecord(roRoleRes.json, ctx, "roRole").id, ctx, "roRoleId");

      const resIdentifier = `https://s10-${crypto.randomUUID().slice(0, 8)}.e2e.test/v1`;
      const resCreate = await ctx.http.postJson(
        "/v1/resources",
        { name: "S10 Real API", identifier: resIdentifier, scopes: ["tools:read"] },
        { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
      );
      ctx.assert.equal(resCreate.status, 201);
      const resourceId = asStr(asRecord(resCreate.json, ctx, "resource").id, ctx, "resourceId");

      let grantId: string | undefined;
      try {
        await addOrgMember(ctx, adminToken, ctx.org, adminUser.id, "member");
        const agent = await createAgent(ctx, adminToken, ctx.org, adminUser.id, "s10-agt");

        ctx.assert.equal(
          (
            await ctx.http.postJson(
              `/v1/accounts/${encodeURIComponent(adminUser.id)}/roles/${encodeURIComponent(writeRoleId)}`,
              {},
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
          ).status,
          204,
        );
        ctx.assert.equal(
          (
            await ctx.http.postJson(
              `/v1/accounts/${encodeURIComponent(readOnlyUser.id)}/roles/${encodeURIComponent(roRoleId)}`,
              {},
              { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
            )
          ).status,
          204,
        );

        const loginViaBff = async (httpClient: HttpClient, email: string, password: string) => {
          const lRes = await httpClient.get("/bff/login");
          ctx.assert.equal(lRes.status, 302);
          const aRes = await httpClient.get(new URL(lRes.location!, ctx.baseUrl).toString());
          ctx.assert.equal(aRes.status, 302);
          const iid = extractInteractionId(aRes.location, ctx);
          const siRes = await httpClient.postJson(`/t/${ctx.tenant}/interaction/${encodeURIComponent(iid)}/sign-in`, {
            email,
            password,
          });
          ctx.assert.equal(siRes.status, 200);
          const cbUrl = new URL(asStr(asRecord(siRes.json, ctx, "signIn").redirect_to, ctx, "redirect_to"));
          const cbRes = await httpClient.get(`/bff/callback${cbUrl.search}`);
          ctx.assert.equal(cbRes.status, 302);
        };

        // Admin operator BFF flow
        const adminHttp = new HttpClient(ctx.baseUrl);
        await loginViaBff(adminHttp, adminUser.email, adminUser.password);

        const [bffAudit, bffRes] = await Promise.all([
          adminHttp.get("/bff/api/audit?limit=10"),
          adminHttp.get("/bff/api/resources"),
        ]);
        ctx.assert.equal(bffAudit.status, 200);
        ctx.assert.ok(asArray(asRecord(bffAudit.json, ctx, "audit").items, ctx, "items").length >= 1);
        ctx.assert.equal(bffRes.status, 200);
        const resItems = asArray(asRecord(bffRes.json, ctx, "resources").items, ctx, "items");
        ctx.assert.ok(resItems.some((r) => (r as Record<string, unknown>).id === resourceId), "BFF must expose real DB resource");

        const bffGrant = await adminHttp.postJson(`/bff/api/orgs/${ctx.org}/grants`, {
          agent_id: agent.agentId,
          account_id: adminUser.id,
          scopes: ["tools:read"],
          resource: resIdentifier,
        });
        ctx.assert.equal(bffGrant.status, 201, `BFF grant creation failed: ${bffGrant.text}`);
        grantId = asStr(asRecord(bffGrant.json, ctx, "grant").id, ctx, "grantId");

        const logoutRes = await adminHttp.postJson("/bff/logout", {});
        ctx.assert.equal(logoutRes.status, 204);

        // Read-only operator BFF flow + negative write guard
        const roHttp = new HttpClient(ctx.baseUrl);
        await loginViaBff(roHttp, readOnlyUser.email, readOnlyUser.password);
        const sess = await roHttp.get("/bff/session");
        ctx.assert.equal(sess.status, 200);
        ctx.assert.equal(asRecord(sess.json, ctx, "sess").management, "read");

        ctx.assert.equal((await roHttp.get("/bff/api/audit?limit=5")).status, 200);
        ctx.assert.equal((await roHttp.get("/bff/api/resources")).status, 200);

        const blockedCreate = await roHttp.postJson("/bff/api/resources", {
          name: "Blocked",
          identifier: "https://blocked-s10.e2e.test/v1",
          scopes: ["x:y"],
        });
        ctx.assert.problem(blockedCreate, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${ctx.org}/grants/${encodeURIComponent(grantId)}`, {
            useJar: false,
            headers: { authorization: `Bearer ${adminToken}` },
          });
        }
        await ctx.http.delete(`/v1/resources/${encodeURIComponent(resourceId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await ctx.http.delete(`/v1/roles/${encodeURIComponent(writeRoleId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await ctx.http.delete(`/v1/roles/${encodeURIComponent(roRoleId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${adminToken}` },
        });
        await adminUser.remove();
        await readOnlyUser.remove();
      }
    },
  },

  // Scenario 11: Enterprise SAML 2.0 SSO + Single Logout (F06, F10)
  {
    id: "T4-S11",
    name: "Scenario 11: Enterprise SAML 2.0 SSO + Single Logout (Metadata -> Signed Assertion ACS -> RP Session -> SLO)",
    featureId: "F10",
    reqId: "R4 / M1",
    milestone: "M1",
    tier: 4,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createTempClient(ctx, adminToken, "s11-saml");
      const connId = ctx.fixtures.prefix("s11").slice(0, 28).replace(/-+$/g, "");
      const idpEntity = `https://idp-${connId}.e2e.test/metadata`;
      const idpSloUrl = `https://idp-${connId}.e2e.test/slo`;
      const domain = `${connId}.e2e.test`;
      const samlEmail = `alice@${domain}`;
      let createdAccountId: string | undefined;

      const cleanupConnector = async () => {
        const tok = await ctx.fixtures.getAdminToken(ctx.http).catch(() => adminToken);
        await ctx.http.delete(`/v1/saml-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: { authorization: `Bearer ${tok}` },
        });
      };
      ctx.fixtures.registerCleanup(`delete s11 saml ${connId}`, cleanupConnector);

      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        const cRes = await ctx.http.postJson(
          "/v1/saml-connectors",
          {
            connector_id: connId,
            display_name: "Enterprise Okta SAML",
            metadata_xml: buildSamlIdpMetadata({
              entityId: idpEntity,
              ssoUrl: `https://idp-${connId}.e2e.test/sso`,
              sloUrl: idpSloUrl,
            }),
            email_domains: [domain],
          },
          { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
        );
        ctx.assert.equal(cRes.status, 201, `create SAML connector failed: ${cRes.text}`);
        const cBody = asRecord(cRes.json, ctx, "saml connector");
        const acsUrl = asStr(cBody.acs_url, ctx, "acs_url");
        const sloUrl = asStr(cBody.slo_url, ctx, "slo_url");
        const spEntityId = asStr(cBody.sp_metadata_url, ctx, "sp_metadata_url");

        const metaRes = await ctx.http.get(`/t/${ctx.tenant}/sso/${connId}/metadata`, { useJar: false });
        ctx.assert.equal(metaRes.status, 200);
        ctx.assert.includes(metaRes.text, 'WantAssertionsSigned="true"');
        ctx.assert.includes(metaRes.text, "HTTP-POST");
        ctx.assert.includes(metaRes.text, "HTTP-Redirect");
        ctx.assert.ok(!metaRes.text.includes("KeyDescriptor"), "SP metadata must not publish KeyDescriptor");

        const pkce = generatePkce();
        const authRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: client.clientId,
            redirect_uri: client.redirectUri,
            scope: "openid profile email",
            state: crypto.randomUUID(),
            nonce: crypto.randomUUID(),
            code_challenge: pkce.challenge,
            code_challenge_method: "S256",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(authRes.status, 302);
        const iid = extractInteractionId(authRes.location, ctx);

        const ssoAuth = await userHttp.get(
          `/t/${ctx.tenant}/sso/${connId}/authorize?interaction=${encodeURIComponent(iid)}`,
        );
        ctx.assert.equal(ssoAuth.status, 302);
        const idpUrl = new URL(ssoAuth.location!);
        const samlReqB64 = asStr(idpUrl.searchParams.get("SAMLRequest"), ctx, "SAMLRequest");
        const relayState = asStr(idpUrl.searchParams.get("RelayState"), ctx, "RelayState");
        const authnXml = inflateSamlRedirect(samlReqB64);
        const reqId = /\bID="([^"]+)"/.exec(authnXml)?.[1];
        ctx.assert.ok(reqId, "missing AuthnRequest ID");

        const signedResp = buildSignedSamlResponse({
          issuer: idpEntity,
          inResponseTo: reqId,
          recipient: acsUrl,
          audience: spEntityId,
          nameId: samlEmail,
          email: samlEmail,
          emailVerified: true,
        });
        const encodedResp = encodeSamlPost(signedResp);

        const acsRes = await userHttp.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodedResp,
          RelayState: relayState,
        });
        ctx.assert.equal(acsRes.status, 302, `SAML ACS failed: ${acsRes.text}`);
        const code = new URL(acsRes.location!).searchParams.get("code");
        ctx.assert.ok(code, "expected OIDC code from SAML ACS");

        // Negative check: replaying exact signed SAMLResponse / RelayState rejected
        const replayAcs = await userHttp.postForm(`/t/${ctx.tenant}/sso/${connId}/acs`, {
          SAMLResponse: encodedResp,
          RelayState: relayState,
        });
        assertRejectedStatus(ctx, replayAcs, [400, 401, 403, 409], "SAML assertion replay");

        const tokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: client.redirectUri,
            code_verifier: pkce.verifier,
          },
          { useJar: false, headers: { authorization: encodeBasic(client.clientId, client.clientSecret!) } },
        );
        ctx.assert.equal(tokRes.status, 200);
        const idClaims = decodeJwtParts(asStr(asRecord(tokRes.json, ctx, "tok").id_token, ctx, "id_token"), ctx).payload;
        ctx.assert.equal(idClaims.email, samlEmail);
        createdAccountId = asStr(idClaims.sub, ctx, "sub");

        ctx.assert.equal((await userHttp.get(`/t/${ctx.tenant}/account`)).status, 200);

        const sloQuery = buildSignedLogoutRequestRedirectQuery({
          issuer: idpEntity,
          destination: sloUrl,
          nameId: samlEmail,
          relayState: "s11-slo",
        });
        const sloRes = await userHttp.get(`/t/${ctx.tenant}/sso/${connId}/slo?${sloQuery}`);
        ctx.assert.equal(sloRes.status, 302, `SAML Redirect SLO failed: ${sloRes.text}`);
        const sloLoc = new URL(sloRes.location!);
        ctx.assert.equal(sloLoc.origin, new URL(idpSloUrl).origin);
        const sloRespXml = inflateSamlRedirect(asStr(sloLoc.searchParams.get("SAMLResponse"), ctx, "SLO SAMLResponse"));
        ctx.assert.includes(sloRespXml, "urn:oasis:names:tc:SAML:2.0:status:Success");

        ctx.assert.equal((await userHttp.get(`/t/${ctx.tenant}/account`)).status, 401, "SLO must clear user session");
      } finally {
        if (createdAccountId) {
          await ctx.http.delete(
            `/v1/accounts/${encodeURIComponent(createdAccountId)}?confirm=${encodeURIComponent(samlEmail)}`,
            { useJar: false, headers: { authorization: `Bearer ${adminToken}` } },
          );
        }
        await cleanupConnector();
        await client.remove();
      }
    },
  },

  // Scenario 12: Cross-App Session Termination (F02, F28)
  {
    id: "T4-S12",
    name: "Scenario 12: Cross-App Session Termination (Multi-RP Login -> End-Session -> Back-Channel Logout logout_token Verified by RPs)",
    featureId: "F28",
    reqId: "R1-04, R1",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const account = await createTempAccount(ctx, adminToken, "s12");
      const bclUri = `${receivers.baseUrl}/bcl`;
      const rp1 = await createTempClient(ctx, adminToken, "s12-rp1", {
        backchannelLogoutUri: bclUri,
        backchannelLogoutSessionRequired: true,
      });
      const rp2 = await createTempClient(ctx, adminToken, "s12-rp2", {
        backchannelLogoutUri: bclUri,
        backchannelLogoutSessionRequired: true,
      });
      const userHttp = new HttpClient(ctx.baseUrl);
      try {
        await receivers.setScenario({
          bcl: {
            jwksUri: `${ctx.baseUrl}/t/${ctx.tenant}/.well-known/jwks.json`,
            expectedIssuer: tenantIssuer(ctx),
          },
        });

        const tok1 = await performAuthCodeFlow(ctx, userHttp, {
          clientId: rp1.clientId,
          clientSecret: rp1.clientSecret,
          redirectUri: rp1.redirectUri,
          email: account.email,
          password: account.password,
        });

        // Silent SSO on RP2 reusing session cookie
        const pkce2 = generatePkce();
        const auth2 = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/authorize?${new URLSearchParams({
            response_type: "code",
            client_id: rp2.clientId,
            redirect_uri: rp2.redirectUri,
            scope: "openid profile email",
            state: crypto.randomUUID(),
            nonce: crypto.randomUUID(),
            code_challenge: pkce2.challenge,
            code_challenge_method: "S256",
            organization: ctx.org,
          }).toString()}`,
        );
        ctx.assert.equal(auth2.status, 302);
        const code2 = new URL(auth2.location!, ctx.baseUrl).searchParams.get("code");
        ctx.assert.ok(code2, "silent SSO for RP2 must issue code");

        const tok2Res = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "authorization_code",
            code: code2,
            redirect_uri: rp2.redirectUri,
            code_verifier: pkce2.verifier,
          },
          { useJar: false, headers: { authorization: encodeBasic(rp2.clientId, rp2.clientSecret!) } },
        );
        ctx.assert.equal(tok2Res.status, 200);

        const endRes = await userHttp.get(
          `/t/${ctx.tenant}/oauth2/end-session?${new URLSearchParams({
            id_token_hint: tok1.idToken,
            post_logout_redirect_uri: rp1.postLogoutRedirectUri,
            state: "s12",
          }).toString()}`,
        );
        ctx.assert.equal(endRes.status, 302);
        const endLoc = new URL(endRes.location!);
        ctx.assert.equal(`${endLoc.origin}${endLoc.pathname}`, rp1.postLogoutRedirectUri);
        ctx.assert.equal(endLoc.searchParams.get("state"), "s12");

        const hits = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "bcl", action: "bcl" });
          const verified = items.filter((r) => r.verified === true && r.meta?.sub === account.id);
          return verified.length >= 2 ? verified : null;
        });

        const jtis = new Set<string>();
        for (const h of hits) {
          jtis.add(asStr(h.meta?.jti, ctx, "bcl jti"));
          ctx.assert.ok(typeof h.meta?.sid === "string" && h.meta.sid.length > 0, "bcl sid missing");
          const payload = decodeJwtParts(asStr(asRecord(h.body, ctx, "bcl body").logout_token, ctx, "logout_token"), ctx).payload;
          ctx.assert.equal(payload.nonce, undefined, "logout_token must not contain nonce");
        }
        ctx.assert.ok(jtis.size >= 2, "each RP must receive a distinct logout_token jti");

        // Negative check: replaying captured logout_token to /bcl rejected (replayed jti)
        const capturedTok = asStr(asRecord(hits[0]!.body, ctx, "hit body").logout_token, ctx, "logout_token");
        const replayRes = await ctx.http.postForm(bclUri, { logout_token: capturedTok }, { useJar: false });
        ctx.assert.equal(replayRes.status, 400, `replayed logout_token must be rejected: ${replayRes.text}`);

        ctx.assert.equal((await userHttp.get(`/t/${ctx.tenant}/account`)).status, 401, "session must be terminated");
      } finally {
        await rp2.remove();
        await rp1.remove();
        await account.remove();
      }
    },
  },
];
