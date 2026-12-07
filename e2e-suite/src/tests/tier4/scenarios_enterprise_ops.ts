import { createHash, createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";
import { resolve } from "node:path";
import {
  createRemoteJWKSet,
  decodeProtectedHeader,
  jwtVerify,
  SignJWT,
} from "jose";
import type { MockHandle, MockRequestRecord } from "../../../mocks/types.ts";
import {
  base64UrlDecode,
  base64UrlEncode,
  generatePkce,
  signWebhookSignature,
  totpCode,
} from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

const DEFAULT_REDIRECT_URI = "http://localhost:5173/bff/callback";
const STRONG_PASSWORD = "Monaca-E2E-Pass!2026";

function adminHeaders(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

function asObj(value: unknown, ctx: TestContext, label = "JSON object"): Record<string, unknown> {
  ctx.assert.ok(
    value !== null && typeof value === "object" && !Array.isArray(value),
    `${label}: expected JSON object`,
  );
  return value as Record<string, unknown>;
}

function asArr(value: unknown, ctx: TestContext, label = "JSON array"): unknown[] {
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
    header: asObj(header, ctx, "JWT header"),
    payload: asObj(payload, ctx, "JWT payload"),
  };
}

function extractQueryParam(location: string, param: string, baseUrl: string): string | null {
  try {
    return new URL(location, baseUrl).searchParams.get(param);
  } catch {
    return null;
  }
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
  return cleanLabel.length > 0
    ? `s-${runTag}-${cleanLabel}-${labelHash}`
    : `s-${runTag}-${labelHash}`;
}

function makeShortConnectorId(ctx: TestContext, label: string): string {
  idSeq += 1;
  const runTag = createHash("sha256").update(ctx.fixtures.runId).digest("hex").slice(0, 6);
  const labelHash = createHash("sha256").update(`${label}:${idSeq}`).digest("hex").slice(0, 6);
  const cleanLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 12)
    .replace(/-+$/g, "");
  return cleanLabel.length > 0
    ? `c-${runTag}-${cleanLabel}-${labelHash}`
    : `c-${runTag}-${labelHash}`;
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
      const res = await fn();
      if (res) return res;
    } catch (err) {
      lastErr = err;
    }
    await Bun.sleep(intervalMs);
  }
  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for ${label}${lastErr ? `: ${String(lastErr)}` : ""}`,
  );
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
    await Bun.sleep(120);
  }
  return last;
}

// ---------------------------------------------------------------------------
// Account / Client / Org / Resource Lifecycle Helpers
// ---------------------------------------------------------------------------

interface CreatedAccount {
  id: string;
  email: string;
  password: string;
}

async function createAccount(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  label: string,
  opts: {
    password?: string;
    displayName?: string;
    joinOrg?: boolean;
    org?: string;
    customAttributes?: Record<string, unknown>;
  } = {},
): Promise<CreatedAccount> {
  const email = ctx.fixtures.email(label);
  const password = opts.password ?? `P@ss-${crypto.randomUUID().slice(0, 12)}!`;
  const payload: Record<string, unknown> = {
    email,
    display_name: opts.displayName ?? `E2E ${label}`,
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
  const id = String(asObj(res.json, ctx, "created account").id ?? "");
  ctx.assert.ok(id.startsWith("acc_"), `expected acc_ id, got ${id}`);

  if (opts.joinOrg ?? true) {
    const orgSlug = opts.org ?? ctx.org;
    const memRes = await http.postJson(
      `/v1/orgs/${encodeURIComponent(orgSlug)}/members`,
      { account_id: id, role: "member" },
      { useJar: false, headers: adminHeaders(adminToken) },
    );
    ctx.assert.equal(memRes.status, 201, `addOrgMember(${label}) status: ${memRes.text}`);
  }
  return { id, email, password };
}

async function deleteAccountSafe(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  accountId: string | undefined,
  email: string | undefined,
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

async function findAndDeleteAccountByEmail(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  email: string,
): Promise<void> {
  ctx.fixtures.assertNotProtected(email);
  const res = await http.get(`/v1/accounts?query=${encodeURIComponent(email)}`, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  if (res.status !== 200 || !res.json || typeof res.json !== "object") return;
  const items = (res.json as { items?: Array<{ id?: string; email?: string }> }).items ?? [];
  for (const item of items) {
    if (item.email?.toLowerCase() === email.toLowerCase() && item.id) {
      await deleteAccountSafe(ctx, http, adminToken, item.id, item.email);
    }
  }
}

async function deleteAccountByIdLookup(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  accountId: string | undefined,
  fallbackEmail?: string,
): Promise<void> {
  if (!accountId) return;
  let email = fallbackEmail;
  const getRes = await http
    .get(`/v1/accounts/${encodeURIComponent(accountId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => null);
  if (getRes && getRes.status === 200 && getRes.json && typeof getRes.json === "object") {
    const rec = getRes.json as { email?: unknown };
    if (typeof rec.email === "string" && rec.email.length > 0) {
      email = rec.email;
    }
  }
  if (email) {
    await deleteAccountSafe(ctx, http, adminToken, accountId, email);
  }
}

interface CreatedClient {
  rowId: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
}

async function createClient(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  label: string,
  opts: {
    kind?: "public" | "confidential";
    redirectUris?: string[];
    postLogoutRedirectUris?: string[];
    scopes?: string[];
    isThirdParty?: boolean;
  } = {},
): Promise<CreatedClient> {
  const clientId = safeClientId(ctx, label);
  const redirectUri = opts.redirectUris?.[0] ?? DEFAULT_REDIRECT_URI;
  const res = await http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${label}`,
      kind: opts.kind ?? "public",
      redirect_uris: opts.redirectUris ?? [redirectUri],
      post_logout_redirect_uris: opts.postLogoutRedirectUris ?? [],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
      is_third_party: opts.isThirdParty ?? false,
    },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(res.status, 201, `createClient(${label}) status: ${res.text}`);
  const body = asObj(res.json, ctx, "created client");
  const rowId = String(body.id ?? "");
  ctx.assert.match(rowId, /^cli_/, `client rowId must start with cli_, got "${rowId}"`);
  return {
    rowId,
    clientId,
    clientSecret: typeof body.client_secret === "string" ? body.client_secret : undefined,
    redirectUri,
  };
}

async function deleteClientSafe(
  ctx: TestContext,
  http: HttpClient,
  adminToken: string,
  rowId: string | undefined,
): Promise<void> {
  if (!rowId) return;
  ctx.fixtures.assertNotProtected(rowId);
  await http
    .delete(`/v1/clients/${encodeURIComponent(rowId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function deleteResourceSafe(
  http: HttpClient,
  adminToken: string,
  path: string,
): Promise<void> {
  await http
    .delete(path, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

// ---------------------------------------------------------------------------
// OAuth2 / OIDC & Social Flow Helpers (isolated HttpClient per user)
// ---------------------------------------------------------------------------

async function beginAuthorize(
  ctx: TestContext,
  http: HttpClient,
  opts: {
    tenant?: string;
    clientId: string;
    redirectUri?: string;
    scope?: string;
    org?: string;
    resource?: string;
    state?: string;
    nonce?: string;
    maxAge?: string;
    prompt?: string;
  },
): Promise<{
  iid?: string;
  code?: string;
  location: string;
  verifier: string;
  state: string;
  nonce: string;
  redirectUri: string;
}> {
  const tenant = opts.tenant ?? ctx.tenant;
  const redirectUri = opts.redirectUri ?? DEFAULT_REDIRECT_URI;
  const pkce = generatePkce();
  const state = opts.state ?? crypto.randomUUID();
  const nonce = opts.nonce ?? crypto.randomUUID();
  const qs = new URLSearchParams({
    response_type: "code",
    client_id: opts.clientId,
    redirect_uri: redirectUri,
    scope: opts.scope ?? "openid profile email",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
  });
  if (opts.org !== undefined) qs.set("organization", opts.org);
  if (opts.resource) qs.set("resource", opts.resource);
  if (opts.maxAge !== undefined) qs.set("max_age", opts.maxAge);
  if (opts.prompt) qs.set("prompt", opts.prompt);

  const res = await http.get(`/t/${tenant}/oauth2/authorize?${qs.toString()}`);
  ctx.assert.equal(res.status, 302, `authorize expected 302, got ${res.status}: ${res.text}`);
  ctx.assert.ok(res.location, "authorize missing Location");
  const parsed = new URL(res.location, http.baseUrl);
  return {
    iid: parsed.searchParams.get("interaction") ?? undefined,
    code: parsed.searchParams.get("code") ?? undefined,
    location: res.location,
    verifier: pkce.verifier,
    state,
    nonce,
    redirectUri,
  };
}

async function exchangeAuthCode(
  ctx: TestContext,
  http: HttpClient,
  opts: {
    tenant?: string;
    code: string;
    verifier: string;
    clientId: string;
    clientSecret?: string;
    redirectUri?: string;
    resource?: string;
  },
): Promise<{
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenResponse: Record<string, unknown>;
}> {
  const tenant = opts.tenant ?? ctx.tenant;
  const form: Record<string, string> = {
    grant_type: "authorization_code",
    code: opts.code,
    redirect_uri: opts.redirectUri ?? DEFAULT_REDIRECT_URI,
    code_verifier: opts.verifier,
  };
  if (opts.resource) form.resource = opts.resource;
  const headers: Record<string, string> = {};
  if (opts.clientSecret) {
    headers.authorization = `Basic ${btoa(`${opts.clientId}:${opts.clientSecret}`)}`;
  } else {
    form.client_id = opts.clientId;
  }
  const res = await http.postForm(`/t/${tenant}/oauth2/token`, form, {
    useJar: false,
    headers,
  });
  ctx.assert.equal(res.status, 200, `token exchange expected 200, got ${res.status}: ${res.text}`);
  const body = asObj(res.json, ctx, "token response");
  const accessToken = String(body.access_token ?? "");
  ctx.assert.ok(accessToken.length > 0, "token response missing access_token");
  return {
    accessToken,
    idToken: typeof body.id_token === "string" ? body.id_token : undefined,
    refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
    tokenResponse: body,
  };
}

async function runAuthCodeFlow(
  ctx: TestContext,
  http: HttpClient,
  opts: {
    tenant?: string;
    clientId: string;
    clientSecret?: string;
    redirectUri?: string;
    email: string;
    password: string;
    scope?: string;
    org?: string;
    resource?: string;
    maxAge?: string;
    approveConsent?: boolean;
    totpSecret?: string;
  },
): Promise<{
  code: string;
  state: string;
  nonce: string;
  verifier: string;
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenResponse: Record<string, unknown>;
}> {
  const tenant = opts.tenant ?? ctx.tenant;
  const auth = await beginAuthorize(ctx, http, {
    tenant,
    clientId: opts.clientId,
    redirectUri: opts.redirectUri,
    scope: opts.scope,
    org: opts.org,
    resource: opts.resource,
    maxAge: opts.maxAge,
  });

  let code = auth.code;
  if (!code) {
    ctx.assert.ok(auth.iid, `authorize did not return code or interaction: ${auth.location}`);
    const siRes = await http.postJson(`/t/${tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in`, {
      identifier: opts.email,
      password: opts.password,
    });
    ctx.assert.equal(siRes.status, 200, `sign-in failed (${siRes.status}): ${siRes.text}`);
    let step = asObj(siRes.json, ctx, "sign-in response");

    if (step.mfa_required === true) {
      ctx.assert.ok(opts.totpSecret, "MFA required but no totpSecret supplied");
      const mfaRes = await http.postJson(`/t/${tenant}/interaction/${encodeURIComponent(auth.iid)}/mfa/verify`, {
        code: totpCode(opts.totpSecret),
        factor: "totp",
      });
      ctx.assert.equal(mfaRes.status, 200, `mfa/verify failed: ${mfaRes.text}`);
      step = asObj(mfaRes.json, ctx, "mfa/verify response");
    }

    if (step.consent_required === true || (!step.redirect_to && opts.approveConsent)) {
      const cRes = await http.postJson(`/t/${tenant}/interaction/${encodeURIComponent(auth.iid)}/consent`, {
        decision: "allow",
        remember: true,
      });
      ctx.assert.equal(cRes.status, 200, `consent failed: ${cRes.text}`);
      step = asObj(cRes.json, ctx, "consent response");
    }

    let redirectTo = typeof step.redirect_to === "string" ? step.redirect_to : "";
    if (redirectTo) {
      const parsed = new URL(redirectTo, http.baseUrl);
      if (!parsed.searchParams.get("code") && parsed.searchParams.get("interaction")) {
        const cRes = await http.postJson(`/t/${tenant}/interaction/${encodeURIComponent(auth.iid)}/consent`, {
          decision: "allow",
          remember: true,
        });
        ctx.assert.equal(cRes.status, 200, `consent failed: ${cRes.text}`);
        redirectTo = String(asObj(cRes.json, ctx, "consent").redirect_to ?? "");
      }
    }
    ctx.assert.ok(redirectTo, `sign-in missing redirect_to: ${siRes.text}`);
    const cbUrl = new URL(redirectTo, http.baseUrl);
    ctx.assert.equal(cbUrl.searchParams.get("state"), auth.state, "OAuth state mismatch");
    code = cbUrl.searchParams.get("code") ?? undefined;
  }

  ctx.assert.ok(code, "missing authorization code");
  const tok = await exchangeAuthCode(ctx, http, {
    tenant,
    code,
    verifier: auth.verifier,
    clientId: opts.clientId,
    clientSecret: opts.clientSecret,
    redirectUri: auth.redirectUri,
    resource: opts.resource,
  });

  return {
    code,
    state: auth.state,
    nonce: auth.nonce,
    verifier: auth.verifier,
    ...tok,
  };
}

async function runSocialBrowserFlow(
  ctx: TestContext,
  http: HttpClient,
  connectorId: string,
  opts: { clientId: string; redirectUri?: string; scope?: string; org?: string },
): Promise<{
  callbackRes: HttpResponse;
  redirectTo: string;
  verifier: string;
  clientId: string;
  redirectUri: string;
}> {
  const auth = await beginAuthorize(ctx, http, {
    clientId: opts.clientId,
    redirectUri: opts.redirectUri,
    scope: opts.scope,
    org: opts.org,
  });
  ctx.assert.ok(auth.iid, "social authorize flow requires interaction id");
  const startRes = await http.get(
    `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth.iid)}`,
  );
  ctx.assert.equal(startRes.status, 302, `connector authorize expected 302, got ${startRes.status}: ${startRes.text}`);
  ctx.assert.ok(startRes.location, "connector authorize missing Location");

  const providerRes = await http.get(startRes.location, { useJar: false });
  ctx.assert.equal(providerRes.status, 302, `social mock authorize expected 302, got ${providerRes.status}: ${providerRes.text}`);
  ctx.assert.ok(providerRes.location, "social mock authorize missing Location");

  const callbackRes = await http.get(providerRes.location);
  return {
    callbackRes,
    redirectTo: callbackRes.location ?? "",
    verifier: auth.verifier,
    clientId: opts.clientId,
    redirectUri: auth.redirectUri,
  };
}

// ---------------------------------------------------------------------------
// Snapshot & Feature Probe Helpers (M4/M5)
// ---------------------------------------------------------------------------

async function withSmsConnectorSnapshot(
  ctx: TestContext,
  adminToken: string,
  fn: () => Promise<void>,
): Promise<void> {
  await ctx.fixtures.withSnapshot(
    {
      label: "sms-connector",
      get: async () => {
        const res = await ctx.http.get("/v1/sms-connector", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(res.status, 200, `GET /v1/sms-connector expected 200, got ${res.status}`);
        return asObj(res.json, ctx, "sms-connector snapshot");
      },
      restore: async (snap) => {
        if (snap.configured === false) {
          await ctx.http.delete("/v1/sms-connector", {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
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

async function withEmailConnectorSnapshot(
  ctx: TestContext,
  adminToken: string,
  fn: () => Promise<void>,
): Promise<void> {
  await ctx.fixtures.withSnapshot(
    {
      label: "email-connector",
      get: async () => {
        const res = await ctx.http.get("/v1/email-connector", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(res.status, 200, `GET /v1/email-connector expected 200, got ${res.status}`);
        return asObj(res.json, ctx, "email-connector snapshot");
      },
      restore: async (snap) => {
        if (snap.configured === false) {
          await ctx.http.delete("/v1/email-connector", {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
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

// ---------------------------------------------------------------------------
// Server Spawn, Direct Routing, mTLS & JCS Audit Helpers (M5)
// ---------------------------------------------------------------------------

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

async function spawnMonacaServer(
  ctx: TestContext,
  envOverrides: Record<string, string>,
): Promise<SpawnedServer> {
  if (!ctx.fixtures.serverBin || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
    ctx.skip("MONACA_SERVER_BIN and DB DSNs are required to spawn isolated server");
  }
  const port = await getFreePort();
  const addr = `127.0.0.1:${port}`;
  const url = `http://${addr}`;
  const stderrChunks: string[] = [];

  const env: Record<string, string | undefined> = {
    ...process.env,
    MONACA_SERVER_ADDR: addr,
    MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? url,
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
      // ignore stream close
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
      // retry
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
  if (!ctx.fixtures.serverBin || !ctx.fixtures.controlDbUrl || !ctx.fixtures.adminDbUrl) {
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
      MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? `http://${addr}`,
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

  const [stdout, stderr] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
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
  if (!otlp) throw new Error("otlp mock not started");

  if (process.env.MONACA_E2E_OTLP_CONFIGURED === "1") {
    await fn(ctx.baseUrl, ctx.http);
    return;
  }
  if (!ctx.fixtures.canProvisionCliTenant()) {
    ctx.skip("requires MONACA_E2E_OTLP_CONFIGURED=1 or local monaca-server CLI");
  }

  const srv = await spawnMonacaServer(ctx, {
    MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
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
    return {
      http: new HttpClient(configured),
      baseUrl: configured,
      isSeparate: true,
      cleanup: async () => {},
    };
  }
  if (configured === ctx.baseUrl) {
    return {
      http: new HttpClient(configured),
      baseUrl: configured,
      isSeparate: false,
      cleanup: async () => {},
    };
  }
  const hasBff = await ctx.http
    .get("/bff/session")
    .then((r) => r.status !== 404)
    .catch(() => false);
  if (!hasBff) {
    return {
      http: new HttpClient(ctx.baseUrl),
      baseUrl: ctx.baseUrl,
      isSeparate: true,
      cleanup: async () => {},
    };
  }
  if (ctx.fixtures.canProvisionCliTenant()) {
    const srv = await spawnMonacaServer(ctx, {
      MONACA_PUBLIC_BASE_URL: process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl,
    });
    return {
      http: new HttpClient(srv.url),
      baseUrl: srv.url,
      isSeparate: true,
      cleanup: () => srv.stop(),
    };
  }
  return {
    http: new HttpClient(ctx.baseUrl),
    baseUrl: ctx.baseUrl,
    isSeparate: false,
    cleanup: async () => {},
  };
}

function readPemOrPath(value: string): string {
  const trimmed = value.trim();
  if (trimmed.includes("-----BEGIN ")) return trimmed;
  return readFileSync(trimmed, "utf8");
}

function loadMtlsMaterialOptional(ctx: TestContext): {
  internalBaseUrl: string;
  cert: string;
  key: string;
  ca?: string;
} | null {
  const certRaw = process.env.MONACA_MTLS_CLIENT_CERT;
  const keyRaw = process.env.MONACA_MTLS_CLIENT_KEY;
  if (!certRaw || !keyRaw) return null;
  return {
    internalBaseUrl: (process.env.MONACA_MTLS_INTERNAL_URL ?? ctx.baseUrl).replace(/\/+$/, ""),
    cert: readPemOrPath(certRaw),
    key: readPemOrPath(keyRaw),
    ca: process.env.MONACA_MTLS_CA_CERT ? readPemOrPath(process.env.MONACA_MTLS_CA_CERT) : undefined,
  };
}

async function attemptMtlsRequest(
  url: string,
  opts: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    cert?: string;
    key?: string;
    ca?: string;
  },
): Promise<{ ok: false; kind: "tls_or_network_error"; error: string } | { ok: true; status: number; text: string; json: unknown }> {
  try {
    const tlsOpts: Record<string, unknown> = {
      rejectUnauthorized: Boolean(opts.ca),
    };
    if (opts.cert) tlsOpts.cert = opts.cert;
    if (opts.key) tlsOpts.key = opts.key;
    if (opts.ca) tlsOpts.ca = opts.ca;

    const res = await fetch(url, {
      method: opts.method ?? "GET",
      headers: { accept: "application/json", ...opts.headers },
      body: opts.body,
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
    return {
      ok: false,
      kind: "tls_or_network_error",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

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
    derTag(0x17, Buffer.from(fmtUtc(new Date(now.getTime() + 3600_000)), "ascii")),
  );
  const serialBytes = randomBytes(8);
  if (serialBytes.every((b) => b === 0)) serialBytes[serialBytes.length - 1] = 1;
  const serial = derInt(serialBytes);
  const version = derTag(0xa0, derInt(2));
  const tbs = derSeq(version, serial, sigAlg, name, validity, name, spkiDer);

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

function tamperPemCertSignature(certPem: string): string {
  const b64 = certPem
    .replace(/-----BEGIN CERTIFICATE-----/g, "")
    .replace(/-----END CERTIFICATE-----/g, "")
    .replace(/\s+/g, "");
  const der = Buffer.from(b64, "base64");
  if (der.length < 16) throw new Error("Certificate PEM too short to tamper");
  const idx = der.length - 5;
  der[idx] = der[idx]! ^ 0xff;
  const tamperedB64 = der.toString("base64").match(/.{1,64}/g)?.join("\n") ?? "";
  return `-----BEGIN CERTIFICATE-----\n${tamperedB64}\n-----END CERTIFICATE-----\n`;
}

function jcsCanonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`Non-finite number: ${String(value)}`);
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : jcsCanonicalize(item))).join(",")}]`;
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
): {
  valid: boolean;
  checked: number;
  firstSeq: number | null;
  lastSeq: number | null;
  lastHash: string | null;
  reason?: string;
  failedSeq?: number;
} {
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
    if (opts?.expectedHeadSeq === 0) {
      return { valid: true, checked: 0, firstSeq: null, lastSeq: null, lastHash: "0".repeat(64) };
    }
    return { valid: false, checked: 0, firstSeq: null, lastSeq: null, lastHash: null, reason: "empty_export" };
  }

  const first = rows[0]!;
  let expectedSeq = first.seq;
  let expectedPrev = first.seq === 1 ? "0".repeat(64) : first.prev_hash;

  if (first.seq === 1 && first.prev_hash !== "0".repeat(64)) {
    return { valid: false, checked: 0, firstSeq: first.seq, lastSeq: null, lastHash: null, reason: "prev_hash_mismatch", failedSeq: first.seq };
  }
  if (first.seq > 1 && !opts?.allowNonGenesisStart) {
    return { valid: false, checked: 0, firstSeq: first.seq, lastSeq: null, lastHash: null, reason: "seq_gap", failedSeq: first.seq };
  }
  if (!/^[0-9a-f]{64}$/.test(expectedPrev)) {
    return { valid: false, checked: 0, firstSeq: first.seq, lastSeq: null, lastHash: null, reason: "prev_hash_mismatch", failedSeq: first.seq };
  }

  let checked = 0;
  let lastHash = expectedPrev;
  for (const row of rows) {
    if (row.seq !== expectedSeq) {
      return { valid: false, checked, firstSeq: first.seq, lastSeq: expectedSeq - 1, lastHash, reason: "seq_gap", failedSeq: row.seq };
    }
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, checked, firstSeq: first.seq, lastSeq: row.seq - 1, lastHash, reason: "prev_hash_mismatch", failedSeq: row.seq };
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
      return { valid: false, checked, firstSeq: first.seq, lastSeq: row.seq - 1, lastHash, reason: "hash_mismatch", failedSeq: row.seq };
    }

    expectedPrev = recomputed;
    lastHash = recomputed;
    expectedSeq += 1;
    checked += 1;
  }

  const lastSeq = rows[rows.length - 1]!.seq;
  if (opts?.expectedHeadSeq !== undefined && lastSeq !== opts.expectedHeadSeq) {
    return { valid: false, checked, firstSeq: first.seq, lastSeq, lastHash, reason: "head_mismatch", failedSeq: lastSeq };
  }
  if (opts?.expectedHeadHash !== undefined && lastHash !== opts.expectedHeadHash) {
    return { valid: false, checked, firstSeq: first.seq, lastSeq, lastHash, reason: "head_mismatch", failedSeq: lastSeq };
  }

  return { valid: true, checked, firstSeq: first.seq, lastSeq, lastHash };
}

// ---------------------------------------------------------------------------
// Tier 4 Real-World Enterprise & Ops Scenarios (T4-S13 .. T4-S24)
// ---------------------------------------------------------------------------

export const tests: TestCase[] = [
  // =========================================================================
  // T4-S13: Scenario 13 — Developer Automation via API Keys (F22, F08, F09)
  // =========================================================================
  {
    id: "T4-S13",
    name: "Scenario 13: Developer Automation via API Keys — create, scoped calls, rotate, old key rejected, audit chain",
    featureId: "F22",
    reqId: "R5-04,R7",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let rwKeyId: string | undefined;
      let roKeyId: string | undefined;
      let roleId: string | undefined;

      try {
        // 1. Admin creates read+write and read-only API keys
        const rwCreate = await ctx.http.postJson(
          "/v1/api-keys",
          { name: ctx.fixtures.prefix("s13-rw"), scopes: ["management:read", "management:write"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rwCreate.status, 201, `create rw api key failed: ${rwCreate.text}`);
        const rwBody = asObj(rwCreate.json, ctx, "rw api key");
        rwKeyId = String(rwBody.id ?? "");
        ctx.assert.ok(rwKeyId.startsWith("akey_"), `expected akey_ id, got ${rwKeyId}`);
        const k1 = String(rwBody.key ?? rwBody.secret ?? rwBody.token ?? rwBody.plaintext_key ?? "");
        ctx.assert.ok(k1.startsWith("mon_"), "plaintext key k1 must start with mon_");

        const roCreate = await ctx.http.postJson(
          "/v1/api-keys",
          { name: ctx.fixtures.prefix("s13-ro"), scopes: ["management:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(roCreate.status, 201, `create ro api key failed: ${roCreate.text}`);
        const roBody = asObj(roCreate.json, ctx, "ro api key");
        roKeyId = String(roBody.id ?? "");
        const roPlain = String(roBody.key ?? roBody.secret ?? roBody.token ?? roBody.plaintext_key ?? "");
        ctx.assert.ok(roPlain.startsWith("mon_"), "read-only key must start with mon_");

        const listRes = await ctx.http.bearerGet("/v1/api-keys", adminToken, { useJar: false });
        ctx.assert.equal(listRes.status, 200, listRes.text);
        ctx.assert.ok(!listRes.text.includes(k1), "GET /v1/api-keys must never leak plaintext key");

        // 2. Automation script uses Bearer k1 to create a role and query accounts
        const roleName = ctx.fixtures.prefix("s13-auto-role");
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Automated role", permissions: ["tools:read"] },
          { useJar: false, headers: adminHeaders(k1) },
        );
        ctx.assert.equal(roleRes.status, 201, `API key POST /v1/roles failed: ${roleRes.text}`);
        roleId = String(asObj(roleRes.json, ctx, "created role").id ?? "");

        const acctsRes = await ctx.http.bearerGet("/v1/accounts?limit=5", k1, { useJar: false });
        ctx.assert.equal(acctsRes.status, 200, `API key GET /v1/accounts failed: ${acctsRes.text}`);
        asArr(asObj(acctsRes.json, ctx, "accounts").items, ctx, "accounts items");

        // 3. Rotate key -> k2
        const rotRes = await ctx.http.postJson(
          `/v1/api-keys/${encodeURIComponent(rwKeyId)}/rotate`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rotRes.status, 200, `rotate api key failed: ${rotRes.text}`);
        const rotBody = asObj(rotRes.json, ctx, "rotated key");
        const k2 = String(rotBody.key ?? rotBody.secret ?? rotBody.token ?? rotBody.plaintext_key ?? "");
        ctx.assert.ok(k2.startsWith("mon_"), "rotated key k2 must start with mon_");
        ctx.assert.notEqual(k2, k1, "rotated key k2 must differ from k1");

        // 4. Negative assertions: old key rejected 401, forged key 401, read-only key cannot write (403)
        const oldAttempt = await ctx.http.bearerGet("/v1/roles", k1, { useJar: false });
        ctx.assert.problem(oldAttempt, 401, "MONACA_UNAUTHORIZED");

        const forgedAttempt = await ctx.http.bearerGet("/v1/roles", `mon_${"0".repeat(48)}`, { useJar: false });
        ctx.assert.problem(forgedAttempt, 401, "MONACA_UNAUTHORIZED");

        const roWrite = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("s13-denied"), permissions: ["tools:read"] },
          { useJar: false, headers: adminHeaders(roPlain) },
        );
        ctx.assert.problem(roWrite, 403, "MONACA_INSUFFICIENT_SCOPE");

        // 5. New key k2 reads tenant audit chain confirming api_key.created + api_key.rotated
        const auditRes = await ctx.http.bearerGet("/v1/audit?action_prefix=api_key&limit=20", k2, {
          useJar: false,
        });
        ctx.assert.equal(auditRes.status, 200, `k2 GET /v1/audit failed: ${auditRes.text}`);
        ctx.assert.ok(!auditRes.text.includes(k1) && !auditRes.text.includes(k2), "audit must not leak plaintext API keys");
        const actions = asArr(asObj(auditRes.json, ctx, "audit").items, ctx, "audit items").map(
          (e) => String((e as { action?: unknown }).action ?? ""),
        );
        ctx.assert.ok(actions.some((a) => a.includes("created")), `expected api_key.created in ${JSON.stringify(actions)}`);
        ctx.assert.ok(actions.some((a) => a.includes("rotated")), `expected api_key.rotated in ${JSON.stringify(actions)}`);
      } finally {
        if (roleId) await deleteResourceSafe(ctx.http, adminToken, `/v1/roles/${encodeURIComponent(roleId)}`);
        if (rwKeyId) await deleteResourceSafe(ctx.http, adminToken, `/v1/api-keys/${encodeURIComponent(rwKeyId)}`);
        if (roKeyId) await deleteResourceSafe(ctx.http, adminToken, `/v1/api-keys/${encodeURIComponent(roKeyId)}`);
      }
    },
  },

  // =========================================================================
  // T4-S14: Scenario 14 — Event-Driven Audit Compliance (F08, F31, F06)
  // =========================================================================
  {
    id: "T4-S14",
    name: "Scenario 14: Event-Driven Audit Compliance — webhook delivery, 500 DLQ, cross-webhook guard & idempotent replay",
    featureId: "F08",
    reqId: "R8-04,R7",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let wh1Id: string | undefined;
      let wh2Id: string | undefined;
      let roleId: string | undefined;

      try {
        // 1. Register primary webhook and secondary webhook (for cross-webhook replay negative test)
        const wh1Res = await ctx.http.postJson(
          "/v1/webhooks",
          { url: `${receivers.baseUrl}/webhook`, events: ["role.created", "role.deleted"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(wh1Res.status, 201, `create wh1 failed: ${wh1Res.text}`);
        const wh1 = asObj(wh1Res.json, ctx, "wh1");
        wh1Id = String(wh1.id ?? "");
        const secret = String(wh1.secret ?? "");
        ctx.assert.ok(wh1Id.length > 0 && secret.length > 0, "webhook id and secret required");

        const wh2Res = await ctx.http.postJson(
          "/v1/webhooks",
          { url: `${receivers.baseUrl}/webhook`, events: ["role.created"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(wh2Res.status, 201, `create wh2 failed: ${wh2Res.text}`);
        wh2Id = String(asObj(wh2Res.json, ctx, "wh2").id ?? "");

        // 2. Simulate receiver 500 failure -> DLQ
        await receivers.setScenario({
          webhook: { signingSecret: secret, failNextN: 10, failStatus: 500, requireDeliveryId: true },
        });
        const roleRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("s14-role"), permissions: ["tools:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(roleRes.status, 201, `create role failed: ${roleRes.text}`);
        roleId = String(asObj(roleRes.json, ctx, "role").id ?? "");

        const dlqDelivery = await pollUntil(async () => {
          const r = await ctx.http.bearerGet(`/v1/webhooks/${encodeURIComponent(wh1Id!)}/deliveries`, adminToken, {
            useJar: false,
          });
          if (r.status !== 200) return null;
          const items = (r.json as { items?: Record<string, unknown>[] })?.items ?? [];
          return (
            items.find((d) => {
              const st = String(d.status ?? d.state ?? "").toLowerCase();
              return st === "dlq" || st === "dead_letter" || st === "failed";
            }) ?? null
          );
        }, 8_000, 200, "webhook delivery to reach DLQ");
        const dlvId = String(dlqDelivery.id ?? "");
        ctx.assert.ok(dlvId.length > 0, "DLQ delivery id missing");

        const failedReqs = await receivers.requests({ provider: "webhook", action: "role.created" });
        ctx.assert.ok(failedReqs.length >= 1, "expected failed webhook attempts at mock receiver");
        const origDeliveryId = failedReqs[0]!.headers["x-monaca-delivery-id"];
        ctx.assert.ok(origDeliveryId && origDeliveryId.length > 0, "X-Monaca-Delivery-Id header missing");

        // 3. Negative: tampered HMAC rejected 401 directly at receiver; cross-webhook replay returns 404
        const badSigRes = await ctx.http.postJson(
          `${receivers.baseUrl}/webhook`,
          { event: "role.created" },
          {
            useJar: false,
            headers: {
              "x-monaca-delivery-id": `tamper_${crypto.randomUUID()}`,
              "x-monaca-signature": signWebhookSignature("wrong-hmac-secret", '{"event":"role.created"}'),
            },
          },
        );
        ctx.assert.equal(badSigRes.status, 401, "receiver must reject tampered HMAC signature with 401");

        const crossReplay = await ctx.http.postJson(
          `/v1/webhooks/${encodeURIComponent(wh2Id)}/deliveries/${encodeURIComponent(dlvId)}/replay`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(crossReplay, 404, "MONACA_NOT_FOUND");

        // 4. Recovery: clear failure, replay once -> verified with identical X-Monaca-Delivery-Id; replay again -> deduplicated
        await receivers.setScenario({
          webhook: { signingSecret: secret, failNextN: 0, requireDeliveryId: true },
        });
        const replay1 = await ctx.http.postJson(
          `/v1/webhooks/${encodeURIComponent(wh1Id)}/deliveries/${encodeURIComponent(dlvId)}/replay`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(replay1.status === 200 || replay1.status === 202, `replay 1 failed: ${replay1.text}`);

        const replayedHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.simulatedFailure !== true && i.verified === true) ?? null;
        }, 6_000, 150, "replayed webhook delivery");
        ctx.assert.equal(replayedHit.headers["x-monaca-delivery-id"], origDeliveryId, "replayed X-Monaca-Delivery-Id mismatch");
        ctx.assert.equal(replayedHit.meta?.signatureValid, true, "replayed HMAC signature must verify");

        const replay2 = await ctx.http.postJson(
          `/v1/webhooks/${encodeURIComponent(wh1Id)}/deliveries/${encodeURIComponent(dlvId)}/replay`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(replay2.status === 200 || replay2.status === 202, `replay 2 failed: ${replay2.text}`);

        const dedupHit = await pollUntil(async () => {
          const items = await receivers.requests({ provider: "webhook", action: "role.created" });
          return items.find((i) => i.meta?.deduplicated === true) ?? null;
        }, 6_000, 150, "deduplicated replay delivery");
        ctx.assert.equal(dedupHit.headers["x-monaca-delivery-id"], origDeliveryId, "second replay kept delivery id");

        // 5. Verify tenant audit chain records role & webhook lifecycle
        const auditRes = await ctx.http.bearerGet("/v1/audit?limit=30", adminToken, { useJar: false });
        ctx.assert.equal(auditRes.status, 200, auditRes.text);
        const auditActions = asArr(asObj(auditRes.json, ctx, "audit").items, ctx, "items").map(
          (i) => String((i as { action?: unknown }).action ?? ""),
        );
        ctx.assert.includesItem(auditActions, "role.created", "tenant audit missing role.created");
        ctx.assert.ok(
          auditActions.some((a) => a.startsWith("webhook.")),
          `tenant audit missing webhook.* events: ${JSON.stringify(auditActions)}`,
        );
      } finally {
        if (roleId) await deleteResourceSafe(ctx.http, adminToken, `/v1/roles/${encodeURIComponent(roleId)}`);
        if (wh1Id) await deleteResourceSafe(ctx.http, adminToken, `/v1/webhooks/${encodeURIComponent(wh1Id)}`);
        if (wh2Id) await deleteResourceSafe(ctx.http, adminToken, `/v1/webhooks/${encodeURIComponent(wh2Id)}`);
      }
    },
  },

  // =========================================================================
  // T4-S15: Scenario 15 — Policy-Driven Login Guardrails (F32, F33, F02)
  // =========================================================================
  {
    id: "T4-S15",
    name: "Scenario 15: Policy-Driven Login Guardrails — zh-CN branded login, pre-token claim enrichment, deny & timeout",
    featureId: "F32",
    reqId: "R8-03,R8-05,R8-06",
    milestone: "M3",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["receivers"] },
    async run(ctx: TestContext) {
      const receivers = ctx.mocks.get("receivers")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, ctx.http, adminToken, "s15-user");
      const allowedClient = await createClient(ctx, ctx.http, adminToken, "s15-allow", { kind: "confidential" });
      const blockedClient = await createClient(ctx, ctx.http, adminToken, "s15-block", { kind: "confidential" });
      const hookIds: string[] = [];

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "s15 sign-in-experience",
            get: async () => {
              const r = await ctx.http.bearerGet("/v1/sign-in-experience", adminToken, { useJar: false });
              ctx.assert.equal(r.status, 200, r.text);
              return asObj(r.json, ctx, "sie snapshot");
            },
            restore: async (snap) => {
              const origBranding = (snap.branding as Record<string, unknown>) ?? {};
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
                { useJar: false, headers: adminHeaders(adminToken) },
              );
            },
          },
          async () => {
            await ctx.fixtures.withSnapshot(
              {
                label: "s15 sign-in-copy",
                get: async () => {
                  const r = await ctx.http.bearerGet("/v1/sign-in-copy", adminToken, { useJar: false });
                  ctx.assert.equal(r.status, 200, r.text);
                  return asObj(r.json, ctx, "copy snapshot");
                },
                restore: async (snap) => {
                  const langs = (snap.languages as Array<{ language: string; phrases: Record<string, string> }>) ?? [];
                  const zhPrev = langs.find((l) => l.language.toLowerCase() === "zh-cn")?.phrases ?? {};
                  await ctx.http.patchJson(
                    "/v1/sign-in-copy",
                    {
                      default_language: snap.default_language ?? "en",
                      language: "zh-CN",
                      phrases: Object.keys(zhPrev).length > 0 ? zhPrev : { "signIn.title": "" },
                    },
                    { useJar: false, headers: adminHeaders(adminToken) },
                  );
                },
              },
              async () => {
                // 2. Configure zh-CN copy & tenant branding
                const copyPatch = await ctx.http.patchJson(
                  "/v1/sign-in-copy",
                  {
                    default_language: "zh-CN",
                    language: "zh-CN",
                    phrases: { "signIn.title": "企业安全登录中心" },
                  },
                  { useJar: false, headers: adminHeaders(adminToken) },
                );
                ctx.assert.equal(copyPatch.status, 200, `PATCH sign-in-copy failed: ${copyPatch.text}`);

                const siePatch = await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  {
                    branding: {
                      display_name: "Monaca Enterprise Guard",
                      primary_color: "#0F766E",
                      custom_css: ".auth-card{padding:16px;}",
                    },
                  },
                  { useJar: false, headers: adminHeaders(adminToken) },
                );
                ctx.assert.equal(siePatch.status, 200, `PATCH sign-in-experience failed: ${siePatch.text}`);

                const pubCopy = await ctx.http.get(`/t/${ctx.tenant}/sign-in-copy?lang=zh-CN`, { useJar: false });
                ctx.assert.equal(pubCopy.status, 200, pubCopy.text);
                const copyObj = asObj(pubCopy.json, ctx, "pub copy");
                ctx.assert.equal(String(copyObj.language).toLowerCase(), "zh-cn");
                const phrases = asObj(copyObj.phrases, ctx, "phrases");
                ctx.assert.equal(phrases["signIn.title"], "企业安全登录中心");
                for (const [k, v] of Object.entries(phrases)) {
                  ctx.assert.ok(typeof v === "string" && v.length > 0 && v !== k, `phrase ${k} leaked raw key`);
                }

                const pubSie = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
                ctx.assert.equal(pubSie.status, 200, pubSie.text);
                const branding = asObj(asObj(pubSie.json, ctx, "pub sie").branding, ctx, "branding");
                ctx.assert.equal(branding.display_name, "Monaca Enterprise Guard");
                ctx.assert.equal(branding.primary_color, "#0F766E");

                // 3. Negative: XSS / CSS injection rejected 400 or sanitized
                const unsafeCss =
                  "</style><script>alert(1)</script> @import url(https://evil.test/x.css); body{background:expression(alert(1))}";
                const xssPatch = await ctx.http.patchJson(
                  "/v1/sign-in-experience",
                  { branding: { custom_css: unsafeCss } },
                  { useJar: false, headers: adminHeaders(adminToken) },
                );
                if (xssPatch.status === 400) {
                  ctx.assert.problem(xssPatch, 400, "MONACA_INVALID_REQUEST");
                } else {
                  ctx.assert.equal(xssPatch.status, 200, `expected 400 or 200 sanitized, got ${xssPatch.status}`);
                  const afterSie = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
                  const sanitized = String(asObj(asObj(afterSie.json, ctx).branding ?? {}, ctx).custom_css ?? "").toLowerCase();
                  ctx.assert.ok(!sanitized.includes("<script"), "unsafe <script> must be stripped");
                  ctx.assert.ok(!sanitized.includes("expression("), "unsafe expression() must be stripped");
                }

                // 4. Register pre-sign-in, pre-token, post-sign-in hooks -> allowed user login enriches claims
                await receivers.setScenario({
                  hooks: {
                    defaultAction: "allow",
                    rules: [
                      { hookPoint: "pre-sign-in", email: acct.email, action: "allow" },
                      {
                        hookPoint: "pre-token",
                        client_id: allowedClient.clientId,
                        action: "enrich_claims",
                        claims: { department: "security" },
                        idTokenClaims: { department: "security" },
                        accessTokenClaims: { department: "security" },
                      },
                      { hookPoint: "post-sign-in", email: acct.email, action: "allow" },
                    ],
                  },
                });

                for (const [hp, timeoutMs] of [
                  ["pre-sign-in", 250],
                  ["pre-token", 2000],
                  ["post-sign-in", 2000],
                ] as const) {
                  const hRes = await ctx.http.postJson(
                    "/v1/hooks",
                    {
                      hook_point: hp,
                      url: `${receivers.baseUrl}/hooks/${hp}`,
                      enabled: true,
                      timeout_ms: timeoutMs,
                      fail_policy: "fail_closed",
                    },
                    { useJar: false, headers: adminHeaders(adminToken) },
                  );
                  ctx.assert.equal(hRes.status, 201, `create ${hp} hook failed: ${hRes.text}`);
                  hookIds.push(String(asObj(hRes.json, ctx, "hook").id ?? ""));
                }

                const allowHttp = new HttpClient(ctx.baseUrl);
                const tok = await runAuthCodeFlow(ctx, allowHttp, {
                  clientId: allowedClient.clientId,
                  clientSecret: allowedClient.clientSecret,
                  redirectUri: allowedClient.redirectUri,
                  email: acct.email,
                  password: acct.password,
                });
                ctx.assert.ok(tok.idToken, "expected id_token");
                const idClaims = decodeJwtParts(tok.idToken, ctx).payload;
                ctx.assert.equal(idClaims.department, "security", "pre-token claim enrichment missing");

                await pollMockRequests(
                  receivers,
                  { provider: "hooks", action: "post-sign-in" },
                  (items) => items.length >= 1,
                );

                // 5a. Negative: pre-token denies blockedClient without minting tokens
                await receivers.setScenario({
                  hooks: {
                    defaultAction: "allow",
                    rules: [
                      { hookPoint: "pre-sign-in", email: acct.email, action: "allow" },
                      {
                        hookPoint: "pre-token",
                        client_id: blockedClient.clientId,
                        action: "deny",
                        errorCode: "MONACA_HOOK_DENIED",
                        message: "Client blocked by pre-token policy",
                      },
                    ],
                  },
                });
                const blockHttp = new HttpClient(ctx.baseUrl);
                const authBlocked = await beginAuthorize(ctx, blockHttp, {
                  clientId: blockedClient.clientId,
                  redirectUri: blockedClient.redirectUri,
                });
                ctx.assert.ok(authBlocked.iid, "blocked client flow needs interaction id");
                const siBlocked = await blockHttp.postJson(
                  `/t/${ctx.tenant}/interaction/${encodeURIComponent(authBlocked.iid)}/sign-in`,
                  { identifier: acct.email, password: acct.password },
                );
                ctx.assert.equal(siBlocked.status, 200, siBlocked.text);
                const cbBlocked = new URL(
                  String(asObj(siBlocked.json, ctx).redirect_to ?? ""),
                  blockHttp.baseUrl,
                );
                const blockedCode = cbBlocked.searchParams.get("code") ?? "";
                ctx.assert.ok(blockedCode.length > 0, "expected code before pre-token hook rejection");

                const deniedTokRes = await ctx.http.postForm(
                  `/t/${ctx.tenant}/oauth2/token`,
                  {
                    grant_type: "authorization_code",
                    code: blockedCode,
                    redirect_uri: blockedClient.redirectUri,
                    code_verifier: authBlocked.verifier,
                  },
                  {
                    useJar: false,
                    headers: {
                      authorization: `Basic ${btoa(`${blockedClient.clientId}:${blockedClient.clientSecret ?? ""}`)}`,
                    },
                  },
                );
                ctx.assert.ok(
                  deniedTokRes.status === 400 || deniedTokRes.status === 403,
                  `pre-token deny expected 400/403, got ${deniedTokRes.status}: ${deniedTokRes.text}`,
                );

                // 5b. Negative: fail_closed timeout on pre-sign-in aborts cleanly without 500
                await receivers.setScenario({
                  hooks: {
                    defaultAction: "allow",
                    rules: [{ hookPoint: "pre-sign-in", email: acct.email, action: "allow", delayMs: 1200 }],
                  },
                });
                const toHttp = new HttpClient(ctx.baseUrl);
                const authTo = await beginAuthorize(ctx, toHttp, {
                  clientId: allowedClient.clientId,
                  redirectUri: allowedClient.redirectUri,
                });
                ctx.assert.ok(authTo.iid, "timeout test needs interaction id");
                const siTo = await toHttp.postJson(
                  `/t/${ctx.tenant}/interaction/${encodeURIComponent(authTo.iid)}/sign-in`,
                  { identifier: acct.email, password: acct.password },
                );
                ctx.assert.ok(
                  siTo.status === 403 || siTo.status === 502 || siTo.status === 503 || siTo.status === 504,
                  `fail_closed hook timeout expected 403/502/503/504, got ${siTo.status}: ${siTo.text}`,
                );
                ctx.assert.equal(toHttp.jar.getCookie("monaca_session"), undefined, "timed-out sign-in must not set session");
              },
            );
          },
        );
      } finally {
        for (const hid of hookIds) {
          if (hid) await deleteResourceSafe(ctx.http, adminToken, `/v1/hooks/${encodeURIComponent(hid)}`);
        }
        await deleteClientSafe(ctx, ctx.http, adminToken, allowedClient.rowId);
        await deleteClientSafe(ctx, ctx.http, adminToken, blockedClient.rowId);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acct.id, acct.email);
      }
    },
  },

  // =========================================================================
  // T4-S16: Scenario 16 — China Consumer App Onboarding (F34, F04, F02)
  // =========================================================================
  {
    id: "T4-S16",
    name: "Scenario 16: China Consumer App Onboarding — WeChat QR JIT, Feishu auto-link, DingTalk confirm_link & conflict/deny",
    featureId: "F34",
    reqId: "R2-03,R2",
    milestone: "M4",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = ctx.mocks.get("china-social")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const client = await createClient(ctx, ctx.http, adminToken, "s16-app", { kind: "public" });
      const acctA = await createAccount(ctx, ctx.http, adminToken, "s16-feishu-a");
      const acctB = await createAccount(ctx, ctx.http, adminToken, "s16-ding-b");
      const acctC = await createAccount(ctx, ctx.http, adminToken, "s16-ding-c");

      const connWx = makeShortConnectorId(ctx, "s16-wxqr");
      const connFs = makeShortConnectorId(ctx, "s16-feishu");
      const connDt = makeShortConnectorId(ctx, "s16-ding");
      let wxJitSub: string | undefined;
      let wxJitEmail: string | undefined;
      const wxSeedEmail = ctx.fixtures.email("s16-wxqr-jit");

      try {
        for (const [connectorId, provider, policy] of [
          [connWx, "wechat_qr", "auto_link_verified_email"],
          [connFs, "feishu", "auto_link_verified_email"],
          [connDt, "dingtalk", "confirm_link"],
        ] as const) {
          const cRes = await ctx.http.postJson(
            "/v1/connectors",
            {
              connector_id: connectorId,
              provider,
              display_name: `S16 ${provider}`,
              link_policy: policy,
              client_id: `cid_${provider}`,
              client_secret: `sec_${provider}`,
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(cRes.status, 201, `create connector ${provider} failed: ${cRes.text}`);
        }

        // Step 2: WeChat QR JIT sign-in (decode sub/email from id_token since wechat_qr/userinfo omits email)
        const wxOid = `oid_wx_${crypto.randomUUID().slice(0, 8)}`;
        const seedWx = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "wechat_qr",
            openid: wxOid,
            unionid: `uid_${wxOid}`,
            email: wxSeedEmail,
            email_verified: true,
            name: "WeChat Consumer",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedWx.status, 200, seedWx.text);

        const wxHttp = new HttpClient(ctx.baseUrl);
        const wxFlow = await runSocialBrowserFlow(ctx, wxHttp, connWx, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(wxFlow.callbackRes.status, 302, `wechat_qr callback expected 302, got ${wxFlow.callbackRes.status}`);
        const wxCode = extractQueryParam(wxFlow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(wxCode, `wechat_qr callback missing code: ${wxFlow.redirectTo}`);
        const wxTok = await exchangeAuthCode(ctx, wxHttp, {
          code: wxCode,
          verifier: wxFlow.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.ok(wxTok.idToken, "wechat_qr exchange must return id_token");
        const wxClaims = decodeJwtParts(wxTok.idToken, ctx).payload;
        wxJitSub = typeof wxClaims.sub === "string" ? wxClaims.sub : undefined;
        wxJitEmail = typeof wxClaims.email === "string" ? wxClaims.email : undefined;
        ctx.assert.ok(wxJitSub && wxJitSub.startsWith("acc_"), "wechat_qr JIT id_token must carry acc_ sub");

        const wxUi = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, wxTok.accessToken, { useJar: false });
        ctx.assert.equal(wxUi.status, 200, `wechat_qr userinfo failed: ${wxUi.text}`);
        ctx.assert.equal(asObj(wxUi.json, ctx, "wx userinfo").sub, wxJitSub);

        // Step 3: Feishu auto_link_verified_email to existing acctA
        const seedFs = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "feishu",
            email: acctA.email,
            email_verified: true,
            name: "Feishu Consumer",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedFs.status, 200, seedFs.text);

        const fsHttp = new HttpClient(ctx.baseUrl);
        const fsFlow = await runSocialBrowserFlow(ctx, fsHttp, connFs, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(fsFlow.callbackRes.status, 302, fsFlow.callbackRes.text);
        const fsCode = extractQueryParam(fsFlow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(fsCode, `feishu callback missing code: ${fsFlow.redirectTo}`);
        const fsTok = await exchangeAuthCode(ctx, fsHttp, {
          code: fsCode,
          verifier: fsFlow.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        const fsClaims = decodeJwtParts(fsTok.idToken!, ctx).payload;
        ctx.assert.equal(fsClaims.sub, acctA.id, "feishu auto_link must resolve to existing acctA");
        ctx.assert.equal(fsClaims.email, acctA.email);

        // Step 4: DingTalk confirm_link for acctB + conflict negative on acctC + provider_deny
        const dtOid = `oid_dt_${crypto.randomUUID().slice(0, 8)}`;
        const seedDtB = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "dingtalk",
            openid: dtOid,
            unionid: `uid_${dtOid}`,
            subject: dtOid,
            email: acctB.email,
            email_verified: true,
            name: "DingTalk User B",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedDtB.status, 200, seedDtB.text);

        const dtHttpB = new HttpClient(ctx.baseUrl);
        const dtFlowB = await runSocialBrowserFlow(ctx, dtHttpB, connDt, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(dtFlowB.callbackRes.status, 302, dtFlowB.callbackRes.text);
        const linkTok = extractQueryParam(dtFlowB.redirectTo, "social_link", ctx.baseUrl);
        ctx.assert.ok(linkTok, `expected social_link token in ${dtFlowB.redirectTo}`);

        const linkDetails = await dtHttpB.get(`/t/${ctx.tenant}/social/link/${encodeURIComponent(linkTok)}`);
        ctx.assert.equal(linkDetails.status, 200, linkDetails.text);
        ctx.assert.equal(asObj(linkDetails.json, ctx, "link details").email, acctB.email);

        const confirmRes = await dtHttpB.postJson(`/t/${ctx.tenant}/social/link/${encodeURIComponent(linkTok)}/confirm`, {});
        let confirmRedirect = confirmRes.location ?? "";
        if (confirmRes.status === 200 && confirmRes.json && typeof confirmRes.json === "object") {
          const rto = (confirmRes.json as { redirect_to?: unknown }).redirect_to;
          if (typeof rto === "string") confirmRedirect = rto;
        } else {
          ctx.assert.equal(confirmRes.status, 302, `confirm link expected 200/302, got ${confirmRes.status}`);
        }
        const dtCode = extractQueryParam(confirmRedirect, "code", ctx.baseUrl);
        ctx.assert.ok(dtCode, `confirm link missing code: ${confirmRedirect}`);
        const dtTok = await exchangeAuthCode(ctx, dtHttpB, {
          code: dtCode,
          verifier: dtFlowB.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        ctx.assert.equal(decodeJwtParts(dtTok.idToken!, ctx).payload.sub, acctB.id, "dingtalk confirm_link must bind acctB");

        // Negative 1: acctC tries to link the same DingTalk openid -> social_error=taken
        const dtHttpC = new HttpClient(ctx.baseUrl);
        await runAuthCodeFlow(ctx, dtHttpC, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acctC.email,
          password: acctC.password,
        });
        const seedDtC = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "dingtalk",
            openid: dtOid,
            unionid: `uid_${dtOid}`,
            subject: dtOid,
            email: acctC.email,
            email_verified: true,
          },
          { useJar: false },
        );
        ctx.assert.equal(seedDtC.status, 200, seedDtC.text);
        const linkStartC = await dtHttpC.get(`/t/${ctx.tenant}/account/social/${encodeURIComponent(connDt)}/authorize`);
        ctx.assert.equal(linkStartC.status, 302, linkStartC.text);
        const mockLinkC = await ctx.http.get(linkStartC.location ?? "", { useJar: false });
        ctx.assert.equal(mockLinkC.status, 302, mockLinkC.text);
        const linkCbC = await dtHttpC.get(mockLinkC.location ?? "");
        ctx.assert.equal(linkCbC.status, 302, "conflict link expected 302 redirect");
        ctx.assert.includes(linkCbC.location ?? "", "social_error=taken", "expected social_error=taken on duplicate identity");

        // Negative 2: provider_deny -> 502 MONACA_SOCIAL_PROVIDER_ERROR
        await mock.setScenario({ mode: "provider_deny" });
        const denyHttp = new HttpClient(ctx.baseUrl);
        const authDeny = await beginAuthorize(ctx, denyHttp, { clientId: client.clientId, redirectUri: client.redirectUri });
        const startDeny = await denyHttp.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connDt)}/authorize?interaction=${encodeURIComponent(authDeny.iid!)}`,
        );
        ctx.assert.equal(startDeny.status, 302);
        const mockDeny = await ctx.http.get(startDeny.location ?? "", { useJar: false });
        ctx.assert.equal(mockDeny.status, 302);
        const cbDeny = await denyHttp.get(mockDeny.location ?? "");
        ctx.assert.problem(cbDeny, 502, "MONACA_SOCIAL_PROVIDER_ERROR");
      } finally {
        await deleteResourceSafe(ctx.http, adminToken, `/v1/connectors/${encodeURIComponent(connWx)}`);
        await deleteResourceSafe(ctx.http, adminToken, `/v1/connectors/${encodeURIComponent(connFs)}`);
        await deleteResourceSafe(ctx.http, adminToken, `/v1/connectors/${encodeURIComponent(connDt)}`);
        await deleteClientSafe(ctx, ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acctA.id, acctA.email);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acctB.id, acctB.email);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acctC.id, acctC.email);
        if (wxJitSub) {
          await deleteAccountByIdLookup(ctx, ctx.http, adminToken, wxJitSub, wxJitEmail ?? wxSeedEmail);
        }
        await findAndDeleteAccountByEmail(ctx, ctx.http, adminToken, wxSeedEmail);
      }
    },
  },

  // =========================================================================
  // T4-S17: Scenario 17 — China Cloud Delivery Verification (F35, F04, F08)
  // =========================================================================
  {
    id: "T4-S17",
    name: "Scenario 17: China Cloud Delivery Verification — Aliyun SMS (ACS3), Tencent SES (TC3), bad_sig & retry audit",
    featureId: "F35",
    reqId: "R9-01,R2,R7",
    milestone: "M4",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = ctx.mocks.get("china-messaging")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, ctx.http, adminToken, "s17-msg");
      const client = await createClient(ctx, ctx.http, adminToken, "s17-cli", { kind: "public" });

      try {
        await withSmsConnectorSnapshot(ctx, adminToken, async () => {
          await withEmailConnectorSnapshot(ctx, adminToken, async () => {
            // 2. Aliyun SMS (ACS3-HMAC-SHA256)
            const pSms = await ctx.http.patchJson(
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
            ctx.assert.equal(pSms.status, 200, `PATCH /v1/sms-connector failed: ${pSms.text}`);
            ctx.assert.ok(!pSms.text.includes("test_aliyun_secret"), "PATCH response must not echo secret");

            const getSms = await ctx.http.bearerGet("/v1/sms-connector", adminToken, { useJar: false });
            ctx.assert.equal(getSms.status, 200, getSms.text);
            ctx.assert.equal(asObj(getSms.json, ctx).secret_set, true);
            ctx.assert.ok(!getSms.text.includes("test_aliyun_secret"), "GET /v1/sms-connector must not leak secret");

            const phone1 = `+86138011${String(Math.floor(10000 + Math.random() * 89999))}`;
            const sendSms = await ctx.http.postJson(
              `/t/${ctx.tenant}/verification/sms`,
              { phone: phone1, locale: "zh-CN" },
              { useJar: false },
            );
            ctx.assert.equal(sendSms.status, 200, `POST /verification/sms failed: ${sendSms.text}`);

            const smsReqs = await pollMockRequests(
              mock,
              { provider: "aliyun_sms", action: "SendSms" },
              (items) => items.length >= 1,
            );
            ctx.assert.ok(smsReqs.length >= 1, "expected Aliyun SendSms request");
            const smsRec = smsReqs[smsReqs.length - 1]!;
            ctx.assert.equal(smsRec.meta?.signatureScheme, "ACS3-HMAC-SHA256");
            ctx.assert.equal(smsRec.meta?.signatureValid, true);
            const smsOtp = String(smsRec.meta?.codeExtracted ?? "");
            ctx.assert.match(smsOtp, /^\d{6}$/, "expected 6-digit SMS OTP");

            const verifySms = await ctx.http.postJson(
              `/t/${ctx.tenant}/verification/sms/verify`,
              { phone: phone1, code: smsOtp },
              { useJar: false },
            );
            ctx.assert.equal(verifySms.status, 200, verifySms.text);
            ctx.assert.equal(asObj(verifySms.json, ctx).verified, true);

            // 3. Tencent SES (TC3-HMAC-SHA256) email OTP login
            const pEmail = await ctx.http.patchJson(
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
            ctx.assert.equal(pEmail.status, 200, `PATCH /v1/email-connector failed: ${pEmail.text}`);

            const emailHttp = new HttpClient(ctx.baseUrl);
            const auth = await beginAuthorize(ctx, emailHttp, {
              clientId: client.clientId,
              redirectUri: client.redirectUri,
              org: ctx.org,
            });
            ctx.assert.ok(auth.iid, "email OTP login requires interaction id");
            const reqEmailCode = await emailHttp.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code`,
              { email: acct.email },
            );
            ctx.assert.equal(reqEmailCode.status, 200, `sign-in/code failed: ${reqEmailCode.text}`);

            const sesReqs = await pollMockRequests(
              mock,
              { provider: "tencent_ses", action: "SendEmail" },
              (items) => items.length >= 1,
            );
            ctx.assert.ok(sesReqs.length >= 1, "expected Tencent SES SendEmail request");
            const sesRec = sesReqs[sesReqs.length - 1]!;
            ctx.assert.equal(sesRec.meta?.signatureScheme, "TC3-HMAC-SHA256");
            ctx.assert.equal(sesRec.meta?.signatureValid, true);
            const emailOtp = String(sesRec.meta?.codeExtracted ?? "");
            ctx.assert.match(emailOtp, /^\d{6}$/, "expected 6-digit email OTP");

            const verifyEmailCode = await emailHttp.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code/verify`,
              { email: acct.email, code: emailOtp },
            );
            ctx.assert.equal(verifyEmailCode.status, 200, verifyEmailCode.text);
            const authCode = extractQueryParam(
              String(asObj(verifyEmailCode.json, ctx).redirect_to ?? ""),
              "code",
              ctx.baseUrl,
            );
            ctx.assert.ok(authCode, "email code verify missing authorization code");
            const tok = await exchangeAuthCode(ctx, emailHttp, {
              code: authCode,
              verifier: auth.verifier,
              clientId: client.clientId,
              redirectUri: client.redirectUri,
            });
            ctx.assert.equal(decodeJwtParts(tok.idToken!, ctx).payload.email, acct.email);

            // 4. Negative: bad_sig rejected, then failNextN=1 retries and succeeds + audit check
            await mock.setScenario({ mode: "bad_sig" });
            const phone2 = `+86138012${String(Math.floor(10000 + Math.random() * 89999))}`;
            const badSigSms = await ctx.http.postJson(
              `/t/${ctx.tenant}/verification/sms`,
              { phone: phone2 },
              { useJar: false },
            );
            ctx.assert.equal(badSigSms.status, 200, badSigSms.text);
            const badReqs = await pollMockRequests(
              mock,
              { provider: "aliyun_sms", action: "SendSms" },
              (items) => items.some((r) => r.verified === false && r.meta?.signatureValid === false),
            );
            ctx.assert.ok(
              badReqs.some((r) => r.verified === false && r.meta?.signatureValid === false),
              "mock must record failed signature verification on bad_sig",
            );

            await mock.reset();
            await mock.setScenario({ mode: "ok", failNextN: 1, statusCode: 500 });
            const phone3 = `+86138013${String(Math.floor(10000 + Math.random() * 89999))}`;
            const retrySms = await ctx.http.postJson(
              `/t/${ctx.tenant}/verification/sms`,
              { phone: phone3 },
              { useJar: false },
            );
            ctx.assert.equal(retrySms.status, 200, retrySms.text);
            const retryReqs = await pollMockRequests(
              mock,
              { provider: "aliyun_sms", action: "SendSms" },
              (items) => items.length >= 2 && items.some((r) => r.verified === true),
              6_000,
            );
            ctx.assert.ok(retryReqs.length >= 2, "expected outbox retry after failNextN=1");
            ctx.assert.ok(retryReqs.some((r) => r.verified === true), "retry should verify on attempt 2");

            const auditRes = await ctx.http.bearerGet("/v1/audit?action_prefix=sms_connector.&limit=20", adminToken, {
              useJar: false,
            });
            ctx.assert.equal(auditRes.status, 200, auditRes.text);
            ctx.assert.ok(!auditRes.text.includes("test_aliyun_secret"), "audit must not leak Aliyun secret");
            ctx.assert.ok(!auditRes.text.includes("test_tencent_secret"), "audit must not leak Tencent secret");
            const auditItems = asArr(asObj(auditRes.json, ctx).items, ctx, "audit items");
            ctx.assert.ok(auditItems.length >= 1, "expected sms_connector.* audit event");
          });
        });
      } finally {
        await deleteClientSafe(ctx, ctx.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acct.id, acct.email);
      }
    },
  },

  // =========================================================================
  // T4-S18: Scenario 18 — Enterprise Directory Provisioning (F37, F40, F06)
  // =========================================================================
  {
    id: "T4-S18",
    name: "Scenario 18: Enterprise Directory Provisioning — SCIM 2.0 Users & Groups, inherited role, active:false instant revocation",
    featureId: "F40",
    reqId: "R3-01,R3-03,R3",
    milestone: "M4",
    tier: 4,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      const spc = await ctx.http.bearerGet("/scim/v2/ServiceProviderConfig", adminToken, { useJar: false });
      ctx.assert.equal(spc.status, 200, `SCIM ServiceProviderConfig failed: ${spc.text}`);

      const email = ctx.fixtures.email("s18-scim");
      const roleName = ctx.fixtures.prefix("s18-role");
      const groupName = ctx.fixtures.prefix("s18-grp");
      let roleId: string | undefined;
      let scimUserId: string | undefined;
      let scimGroupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        // 2. Create role & client requesting openid billing:read offline_access
        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "SCIM Billing Read", permissions: ["billing:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, rRes.text);
        roleId = String(asObj(rRes.json, ctx).id ?? "");

        const client = await createClient(ctx, ctx.http, adminToken, "s18-cli", {
          kind: "confidential",
          scopes: ["openid", "profile", "email", "billing:read", "offline_access"],
        });
        clientRowId = client.rowId;

        // 3. Provision user & group via SCIM 2.0, bind role to group
        const uRes = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            displayName: "SCIM Provisioned User",
            password: STRONG_PASSWORD,
            emails: [{ value: email, primary: true, type: "work" }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(uRes.status, 201, `POST /scim/v2/Users failed: ${uRes.text}`);
        scimUserId = String(asObj(uRes.json, ctx, "scim user").id ?? "");

        // Ensure org membership if SCIM did not auto-join org
        await ctx.http
          .postJson(
            `/v1/orgs/${encodeURIComponent(ctx.org)}/members`,
            { account_id: scimUserId, role: "member" },
            { useJar: false, headers: adminHeaders(adminToken) },
          )
          .catch(() => {});

        const gRes = await ctx.http.postJson(
          "/scim/v2/Groups",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            displayName: groupName,
            members: [{ value: scimUserId }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `POST /scim/v2/Groups failed: ${gRes.text}`);
        scimGroupId = String(asObj(gRes.json, ctx, "scim group").id ?? "");

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(scimGroupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204, `bind role failed: ${bindRes.text}`);

        // 4. Sign in u1 -> verify inherited role & billing:read scope
        const uHttp = new HttpClient(ctx.baseUrl);
        const tok = await runAuthCodeFlow(ctx, uHttp, {
          clientId: client.clientId,
          clientSecret: client.clientSecret,
          redirectUri: client.redirectUri,
          email,
          password: STRONG_PASSWORD,
          scope: "openid billing:read offline_access",
          org: ctx.org,
        });
        ctx.assert.ok(tok.idToken && tok.refreshToken, "expected id_token and refresh_token");
        const idRoles = asArr(decodeJwtParts(tok.idToken, ctx).payload.roles, ctx, "id_token.roles").map(String);
        ctx.assert.includesItem(idRoles, roleName, "id_token missing inherited SCIM group role");
        const atScopes = asArr(decodeJwtParts(tok.accessToken, ctx).payload.scope, ctx, "access_token.scope").map(String);
        ctx.assert.includesItem(atScopes, "billing:read", "access_token missing inherited billing:read scope");

        // 5. Instant Deprovision: PATCH active: false
        const patchRes = await ctx.http.patchJson(
          `/scim/v2/Users/${encodeURIComponent(scimUserId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "replace", path: "active", value: false }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patchRes.status, 200, `SCIM PATCH active:false failed: ${patchRes.text}`);
        ctx.assert.equal(asObj(patchRes.json, ctx).active, false);

        // 6. Negative assertions: userinfo 401, refresh_token invalid_grant, fresh sign-in 401, invalid SCIM filter 400
        const uiAfter = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tok.accessToken, { useJar: false });
        ctx.assert.equal(uiAfter.status, 401, "deprovisioned access_token must return 401");

        const refAfter = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "refresh_token",
            refresh_token: tok.refreshToken,
            client_id: client.clientId,
          },
          {
            useJar: false,
            headers: { authorization: `Basic ${btoa(`${client.clientId}:${client.clientSecret ?? ""}`)}` },
          },
        );
        ctx.assert.tokenError(refAfter, 400, "invalid_grant");

        const freshHttp = new HttpClient(ctx.baseUrl);
        const auth2 = await beginAuthorize(ctx, freshHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          org: ctx.org,
        });
        const siAfter = await freshHttp.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid!)}/sign-in`,
          { identifier: email, password: STRONG_PASSWORD },
          { useJar: false },
        );
        ctx.assert.equal(siAfter.status, 401, "deprovisioned user sign-in must return 401");

        const badFilter = await ctx.http.bearerGet(
          `/scim/v2/Users?filter=${encodeURIComponent("bad_op")}`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(badFilter.status, 400, `invalid SCIM filter expected 400, got ${badFilter.status}`);
        const errBody = asObj(badFilter.json, ctx, "scim error");
        ctx.assert.equal(errBody.scimType, "invalidFilter");
      } finally {
        if (scimGroupId) await deleteResourceSafe(ctx.http, adminToken, `/scim/v2/Groups/${encodeURIComponent(scimGroupId)}`);
        if (scimUserId) await deleteResourceSafe(ctx.http, adminToken, `/scim/v2/Users/${encodeURIComponent(scimUserId)}`);
        if (roleId) await deleteResourceSafe(ctx.http, adminToken, `/v1/roles/${encodeURIComponent(roleId)}`);
        await deleteClientSafe(ctx, ctx.http, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, ctx.http, adminToken, email);
      }
    },
  },

  // =========================================================================
  // T4-S19: Scenario 19 — Legacy AD/LDAP Hybrid Auth (F37, F41, F08)
  // =========================================================================
  {
    id: "T4-S19",
    name: "Scenario 19: Legacy AD/LDAP Hybrid Auth [ADR-Gated] — service-bind JIT, group mapping, CN sync & RFC 4515 injection defense",
    featureId: "F41",
    reqId: "R3-02,R3-03,R7",
    milestone: "M4",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = ctx.mocks.get("ldap")!;
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);

      const connId = makeShortConnectorId(ctx, "s19-ldap");
      const uid = ctx.fixtures.username("s19_hybrid");
      const email = `${uid}@monaca.test`;
      const roleName = ctx.fixtures.prefix("s19-plat-r");
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        await ldap.setScenario({ allowAnonymous: false, requireBindForSearch: true });
        const seedRes = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "hybrid-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["Hybrid Dev"],
                  mail: [email],
                  memberOf: ["cn=platform,ou=groups,dc=monaca,dc=test"],
                },
              },
            ],
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, seedRes.text);

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Platform LDAP role", permissions: [] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, rRes.text);
        roleId = String(asObj(rRes.json, ctx).id ?? "");

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("s19-plat-g"), description: "Platform LDAP group" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, gRes.text);
        groupId = String(asObj(gRes.json, ctx).id ?? "");
        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204, bindRes.text);

        const client = await createClient(ctx, ctx.http, adminToken, "s19-cli", { kind: "public" });
        clientRowId = client.rowId;

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Hybrid Corp LDAP",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            group_mappings: { "cn=platform,ou=groups,dc=monaca,dc=test": groupId },
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201, `create ldap connector failed: ${connRes.text}`);

        const listConns = await ctx.http.bearerGet("/v1/ldap-connectors", adminToken, { useJar: false });
        ctx.assert.equal(listConns.status, 200, listConns.text);
        ctx.assert.ok(!listConns.text.includes("bind-password-123"), "GET /v1/ldap-connectors must hide bind_password");

        // 3. Initial LDAP auth -> JIT account + mapped group role
        const http1 = new HttpClient(ctx.baseUrl);
        const auth1 = await beginAuthorize(ctx, http1, { clientId: client.clientId, redirectUri: client.redirectUri, org: ctx.org });
        const login1 = await http1.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth1.iid!)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "hybrid-password-123" },
        );
        ctx.assert.equal(login1.status, 200, `LDAP login 1 failed: ${login1.text}`);
        const code1 = extractQueryParam(String(asObj(login1.json, ctx).redirect_to ?? ""), "code", ctx.baseUrl);
        ctx.assert.ok(code1, "LDAP login missing code");
        const tok1 = await exchangeAuthCode(ctx, http1, {
          code: code1,
          verifier: auth1.verifier,
          clientId: client.clientId,
          redirectUri: client.redirectUri,
        });
        const claims1 = decodeJwtParts(tok1.idToken!, ctx).payload;
        ctx.assert.equal(claims1.email, email);
        ctx.assert.includesItem(asArr(claims1.roles, ctx, "roles").map(String), roleName);

        // Update CN in LDAP and re-login with fresh HttpClient -> display_name synced
        const patchEntry = await ctx.http.patchJson(
          `${ldap.controlUrl}/__mock/ldap/entry`,
          {
            dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
            attributes: {
              objectClass: ["top", "person", "inetOrgPerson"],
              uid: [uid],
              cn: ["Hybrid Lead"],
              mail: [email],
              memberOf: ["cn=platform,ou=groups,dc=monaca,dc=test"],
            },
          },
          { useJar: false },
        );
        ctx.assert.equal(patchEntry.status, 200, patchEntry.text);

        const http2 = new HttpClient(ctx.baseUrl);
        const auth2 = await beginAuthorize(ctx, http2, { clientId: client.clientId, redirectUri: client.redirectUri, org: ctx.org });
        const login2 = await http2.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid!)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "hybrid-password-123" },
        );
        ctx.assert.equal(login2.status, 200, `LDAP login 2 failed: ${login2.text}`);
        const accGet = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(email)}`, adminToken, { useJar: false });
        const accItems = asArr(asObj(accGet.json, ctx).items, ctx, "accounts");
        const synced = accItems.find((a) => (a as { email?: string }).email === email) as { display_name?: string } | undefined;
        ctx.assert.equal(synced?.display_name, "Hybrid Lead", "LDAP CN update did not sync to display_name");

        // 4. Negative: RFC 4515 LDAP injection & wrong password rejected 401
        const httpInj = new HttpClient(ctx.baseUrl);
        const authInj = await beginAuthorize(ctx, httpInj, { clientId: client.clientId, redirectUri: client.redirectUri });
        const injRes = await httpInj.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(authInj.iid!)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice)(|(uid=*)", password: "alice-password-123" },
        );
        ctx.assert.problem(injRes, 401, "MONACA_INVALID_CREDENTIALS");

        const httpBadPw = new HttpClient(ctx.baseUrl);
        const authBadPw = await beginAuthorize(ctx, httpBadPw, { clientId: client.clientId, redirectUri: client.redirectUri });
        const badPwRes = await httpBadPw.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(authBadPw.iid!)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "wrong-password" },
        );
        ctx.assert.problem(badPwRes, 401, "MONACA_INVALID_CREDENTIALS");

        const searches = await ldap.requests({ action: "search" });
        ctx.assert.ok(searches.length >= 1, "expected LDAP search requests");
        const injSearch = searches.find((s) => {
          const rfc = String(s.meta?.filterRfc4515 ?? "");
          return rfc.includes("\\29\\28") || rfc.includes("\\2a");
        });
        ctx.assert.ok(injSearch, "expected RFC 4515 escaped injection search filter");
        ctx.assert.ok(!JSON.stringify(injSearch.meta?.filterAst ?? {}).includes('"type":"present"'), "LDAP injection bypassed filter AST");

        // 5. Verify audit chain recorded events
        const auditRes = await ctx.http.bearerGet("/v1/audit?limit=20", adminToken, { useJar: false });
        ctx.assert.equal(auditRes.status, 200, auditRes.text);
        ctx.assert.ok(asArr(asObj(auditRes.json, ctx).items, ctx, "audit").length >= 1);
      } finally {
        await deleteResourceSafe(ctx.http, adminToken, `/v1/ldap-connectors/${encodeURIComponent(connId)}`);
        if (groupId) await deleteResourceSafe(ctx.http, adminToken, `/v1/groups/${encodeURIComponent(groupId)}`);
        if (roleId) await deleteResourceSafe(ctx.http, adminToken, `/v1/roles/${encodeURIComponent(roleId)}`);
        await deleteClientSafe(ctx, ctx.http, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, ctx.http, adminToken, email);
      }
    },
  },

  // =========================================================================
  // T4-S20: Scenario 20 — Schema-Strict HR Onboarding (F38, F39, F02)
  // =========================================================================
  {
    id: "T4-S20",
    name: "Scenario 20: Schema-Strict HR Onboarding — custom attributes, dry_run & CSV/JSON import, OIDC projection, hash-free export",
    featureId: "F38",
    reqId: "R3-04,R3-05",
    milestone: "M4",
    tier: 4,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const deptKey = ctx.fixtures.username("s20_dept");
      const badgeKey = ctx.fixtures.username("s20_badge");
      const client = await createClient(ctx, ctx.http, adminToken, "s20-hr", { kind: "public" });

      const hr1 = ctx.fixtures.email("s20-hr-1");
      const hr2 = ctx.fixtures.email("s20-hr-2");
      const hrCsv = ctx.fixtures.email("s20-hr-csv");
      const badHr = ctx.fixtures.email("s20-hr-bad");
      const batchTag = ctx.fixtures.prefix("s20-hr");

      try {
        // 1. Define custom attributes
        const c1 = await ctx.http.postJson(
          "/v1/custom-attributes",
          { key: deptKey, type: "string", oidc_claim: true, user_writable: false },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(c1.status, 201, `create dept attr failed: ${c1.text}`);

        const c2 = await ctx.http.postJson(
          "/v1/custom-attributes",
          { key: badgeKey, type: "string", pattern: "^B\\d{4}$", oidc_claim: false, user_writable: false },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(c2.status, 201, `create badge attr failed: ${c2.text}`);

        // 2. Negative: reserved claim `sub` rejected 400; invalid badge pattern rejected & not persisted
        const reservedRes = await ctx.http.postJson(
          "/v1/custom-attributes",
          { key: "sub", type: "string", oidc_claim: true },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(reservedRes, 400, "MONACA_INVALID_REQUEST");

        const badImp = await ctx.http.postJson(
          "/v1/accounts/import",
          {
            dry_run: false,
            format: "json",
            users: [{ email: badHr, display_name: "Bad Badge", password: STRONG_PASSWORD, custom_attributes: { [badgeKey]: "BAD" } }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(
          badImp.status === 400 ||
            (badImp.status === 200 && asArr((badImp.json as Record<string, unknown>)?.errors, ctx).length >= 1),
          `invalid custom_attribute import expected 400 or per-row error, got ${badImp.status}: ${badImp.text}`,
        );
        const badSearch = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(badHr)}`, adminToken, { useJar: false });
        ctx.assert.equal(asArr(asObj(badSearch.json, ctx).items, ctx).length, 0, "invalid badge row must not persist");

        // 3. Dry run JSON import (2 valid users) -> valid=2, created=0, none persisted
        const hrUsers = [
          { email: hr1, display_name: "HR One", password: STRONG_PASSWORD, custom_attributes: { [deptKey]: "eng-ops", [badgeKey]: "B1001" } },
          { email: hr2, display_name: "HR Two", password: STRONG_PASSWORD, custom_attributes: { [deptKey]: "security", [badgeKey]: "B1002" } },
        ];
        const dryRes = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: true, format: "json", users: hrUsers },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(dryRes.status, 200, `dry_run import failed: ${dryRes.text}`);
        const dryBody = asObj(dryRes.json, ctx, "dry_run");
        ctx.assert.equal(dryBody.valid, 2);
        ctx.assert.equal(dryBody.created, 0);

        const drySearch = await ctx.http.bearerGet(`/v1/accounts?query=${encodeURIComponent(hr1)}`, adminToken, { useJar: false });
        ctx.assert.equal(asArr(asObj(drySearch.json, ctx).items, ctx).length, 0, "dry_run must not persist");

        // 4. Real JSON import + idempotent on_conflict=skip + CSV import
        const impRes = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: false, format: "json", users: hrUsers },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(impRes.status === 200 || impRes.status === 201, `real import failed: ${impRes.text}`);
        ctx.assert.equal(asObj(impRes.json, ctx).created, 2);

        const skipRes = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: false, format: "json", on_conflict: "skip", users: hrUsers },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(skipRes.status, 200, skipRes.text);
        ctx.assert.equal(asObj(skipRes.json, ctx).created, 0);
        ctx.assert.equal(asObj(skipRes.json, ctx).skipped, 2);

        const csvRes = await ctx.http.postJson(
          "/v1/accounts/import",
          {
            dry_run: false,
            format: "csv",
            csv: `email,display_name,state\n${hrCsv},"HR CSV Three",active`,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(csvRes.status === 200 || csvRes.status === 201, `csv import failed: ${csvRes.text}`);
        ctx.assert.equal(asObj(csvRes.json, ctx).created, 1);

        // 5. Imported HR user signs in -> OIDC claim projection + read-only user_writable=false protection
        const hrHttp = new HttpClient(ctx.baseUrl);
        const tok = await runAuthCodeFlow(ctx, hrHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: hr1,
          password: STRONG_PASSWORD,
          scope: "openid profile email",
        });
        const idClaims = decodeJwtParts(tok.idToken!, ctx).payload;
        ctx.assert.equal(idClaims[deptKey], "eng-ops", "id_token missing projected dept claim");
        ctx.assert.equal(idClaims[badgeKey], undefined, "id_token leaked non-projected badge attribute");

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tok.accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200, uiRes.text);
        const ui = asObj(uiRes.json, ctx, "userinfo");
        ctx.assert.equal(ui[deptKey], "eng-ops");
        ctx.assert.equal(ui[badgeKey], undefined);

        const selfPatch = await hrHttp.patchJson(`/t/${ctx.tenant}/account`, {
          custom_attributes: { [deptKey]: "exec" },
        });
        ctx.assert.ok(
          selfPatch.status === 400 || selfPatch.status === 403,
          `read-only custom_attribute mutation expected 400/403, got ${selfPatch.status}: ${selfPatch.text}`,
        );

        // 6. Export CSV -> includes imported users & custom attrs, excludes secrets/hashes
        const expRes = await ctx.http.bearerGet(
          `/v1/accounts/export?format=csv&query=${encodeURIComponent(batchTag)}`,
          adminToken,
          { useJar: false },
        );
        ctx.assert.equal(expRes.status, 200, expRes.text);
        ctx.assert.includes(expRes.text, hr1);
        ctx.assert.includes(expRes.text, hrCsv);
        ctx.assert.ok(!expRes.text.includes("$argon2id$"), "export leaked argon2id hash");
        ctx.assert.ok(!expRes.text.includes("password_hash"), "export leaked password_hash column");
        ctx.assert.ok(!expRes.text.includes("secret_enc"), "export leaked secret_enc column");
      } finally {
        for (const e of [hr1, hr2, hrCsv, badHr]) {
          await findAndDeleteAccountByEmail(ctx, ctx.http, adminToken, e);
        }
        await deleteClientSafe(ctx, ctx.http, adminToken, client.rowId);
        await deleteResourceSafe(ctx.http, adminToken, `/v1/custom-attributes/${encodeURIComponent(deptKey)}`);
        await deleteResourceSafe(ctx.http, adminToken, `/v1/custom-attributes/${encodeURIComponent(badgeKey)}`);
      }
    },
  },

  // =========================================================================
  // T4-S21: Scenario 21 — Regulated PII & SIEM Compliance (F08, F46, F47)
  // =========================================================================
  {
    id: "T4-S21",
    name: "Scenario 21: Regulated PII & SIEM Compliance — dual audit NDJSON export, tamper checks & GDPR/PIPL personal export",
    featureId: "F46",
    reqId: "R10-01,R10-02,R11-03",
    milestone: "M5",
    tier: 4,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acctA = await createAccount(ctx, ctx.http, adminToken, "s21-pii-a", { displayName: "PII User A" });
      const acctB = await createAccount(ctx, ctx.http, adminToken, "s21-pii-b", { displayName: "PII User B" });
      const tpClient = await createClient(ctx, ctx.http, adminToken, "s21-3p", {
        kind: "public",
        isThirdParty: true,
      });
      let roleId: string | undefined;

      try {
        // 1. Generate tenant audit events & user sessions/consent/TOTP/backup codes
        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: ctx.fixtures.prefix("s21-siem"), permissions: ["tools:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, rRes.text);
        roleId = String(asObj(rRes.json, ctx).id ?? "");
        await ctx.http.delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        roleId = undefined;

        const httpA = new HttpClient(ctx.baseUrl);
        await runAuthCodeFlow(ctx, httpA, {
          clientId: tpClient.clientId,
          redirectUri: tpClient.redirectUri,
          email: acctA.email,
          password: acctA.password,
          approveConsent: true,
        });

        const totpBegin = await httpA.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totpBegin.status, 200, totpBegin.text);
        const totpSecret = String(asObj(totpBegin.json, ctx).secret ?? "");
        ctx.assert.ok(totpSecret.length >= 16, "TOTP secret expected");
        const totpVerify = await httpA.postJson(`/t/${ctx.tenant}/account/mfa/totp/verify`, {
          code: totpCode(totpSecret),
        });
        ctx.assert.equal(totpVerify.status, 200, totpVerify.text);
        const bcRes = await httpA.postJson(`/t/${ctx.tenant}/account/mfa/backup-codes`, {});
        ctx.assert.equal(bcRes.status, 200, bcRes.text);
        const backupCodes = asArr(asObj(bcRes.json, ctx).codes, ctx, "backup codes").map(String);

        // 2. SIEM Export (tenant & org) + offline JCS+SHA-256 verification + read-only invariant
        const tenantPage = await ctx.http.bearerGet("/v1/audit?limit=1", adminToken, { useJar: false });
        ctx.assert.equal(tenantPage.status, 200, tenantPage.text);
        const tenantHead = asObj(asObj(tenantPage.json, ctx).head, ctx, "tenant head");

        const orgVer = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/verify`, adminToken, { useJar: false });
        ctx.assert.equal(orgVer.status, 200, orgVer.text);
        const orgVerObj = asObj(orgVer.json, ctx, "org audit verify");
        ctx.assert.equal(orgVerObj.valid, true);
        const orgHead = asObj(orgVerObj.head, ctx, "org head");

        const tenantExp = await ctx.http.bearerGet("/v1/audit/export", adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(tenantExp.status, 200, tenantExp.text);
        const tVerify = verifyNdjsonAuditExport(tenantExp.text, {
          expectedHeadSeq: Number(tenantHead.seq),
          expectedHeadHash: String(tenantHead.hash),
        });
        ctx.assert.equal(tVerify.valid, true, `tenant NDJSON verify failed: ${JSON.stringify(tVerify)}`);

        const orgExp = await ctx.http.bearerGet(`/v1/orgs/${ctx.org}/audit/export`, adminToken, {
          useJar: false,
          headers: { accept: "application/x-ndjson" },
        });
        ctx.assert.equal(orgExp.status, 200, orgExp.text);
        const oVerify = verifyNdjsonAuditExport(orgExp.text, {
          expectedHeadSeq: Number(orgHead.seq),
          expectedHeadHash: String(orgHead.hash),
        });
        ctx.assert.equal(oVerify.valid, true, `org NDJSON verify failed: ${JSON.stringify(oVerify)}`);

        // Confirm export is read-only
        const tenantPageAfter = await ctx.http.bearerGet("/v1/audit?limit=1", adminToken, { useJar: false });
        const tenantHeadAfter = asObj(asObj(tenantPageAfter.json, ctx).head, ctx);
        ctx.assert.equal(tenantHeadAfter.seq, tenantHead.seq, "audit export must be read-only");
        ctx.assert.equal(tenantHeadAfter.hash, tenantHead.hash);

        // 3. Negative SIEM Tamper: hash_mismatch, prev_hash_mismatch, seq_gap
        const rows = tenantExp.text
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l.length > 0)
          .map((l) => JSON.parse(l) as Record<string, unknown>)
          .filter((o) => typeof o.seq === "number");
        ctx.assert.ok(rows.length >= 3, "expected >= 3 audit rows for tamper checks");

        const mutPayload = rows.map((r) => structuredClone(r));
        mutPayload[1]!.action = "tampered.event";
        ctx.assert.equal(verifyNdjsonAuditExport(mutPayload.map((r) => JSON.stringify(r)).join("\n")).reason, "hash_mismatch");

        const mutPrev = rows.map((r) => structuredClone(r));
        const p0 = String(mutPrev[1]!.prev_hash);
        mutPrev[1]!.prev_hash = (p0[0] === "a" ? "b" : "a") + p0.slice(1);
        ctx.assert.equal(verifyNdjsonAuditExport(mutPrev.map((r) => JSON.stringify(r)).join("\n")).reason, "prev_hash_mismatch");

        const mutGap = [rows[0]!, rows[2]!];
        ctx.assert.equal(verifyNdjsonAuditExport(mutGap.map((r) => JSON.stringify(r)).join("\n")).reason, "seq_gap");

        // 4. GDPR / PIPL Export + Negative Isolation & Disabled User
        const gdprRes = await httpA.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(gdprRes.status, 200, gdprRes.text);
        ctx.assert.includes((gdprRes.headers.get("cache-control") ?? "").toLowerCase(), "no-store");
        const bundle = asObj(gdprRes.json, ctx, "gdpr export");
        ctx.assert.equal(asObj(bundle.account, ctx).id, acctA.id);
        ctx.assert.ok(asArr(bundle.sessions, ctx).length >= 1, "expected active session in export");
        const apps = asArr(bundle.authorized_apps ?? bundle.consents, ctx, "authorized_apps");
        ctx.assert.ok(apps.some((a) => (a as { client_id?: string }).client_id === tpClient.clientId), "expected tpClient consent");
        ctx.assert.ok(asArr(bundle.audit_events ?? bundle.audit_references, ctx).length >= 1, "expected audit references");

        ctx.assert.ok(!gdprRes.text.includes("$argon2id$"), "export leaked argon2id");
        ctx.assert.ok(!gdprRes.text.includes("password_hash"), "export leaked password_hash");
        ctx.assert.ok(!gdprRes.text.includes("secret_enc"), "export leaked secret_enc");
        ctx.assert.ok(!gdprRes.text.includes(totpSecret), "export leaked TOTP secret");
        for (const bc of backupCodes) {
          ctx.assert.ok(!gdprRes.text.includes(bc), "export leaked backup code");
        }

        const unauthGdpr = await ctx.http.get(`/t/${ctx.tenant}/account/export`, { useJar: false });
        ctx.assert.problem(unauthGdpr, 401, "MONACA_UNAUTHORIZED");

        const httpB = new HttpClient(ctx.baseUrl);
        await runAuthCodeFlow(ctx, httpB, {
          clientId: tpClient.clientId,
          redirectUri: tpClient.redirectUri,
          email: acctB.email,
          password: acctB.password,
          approveConsent: true,
        });
        const expB = await httpB.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.equal(expB.status, 200);
        ctx.assert.ok(!expB.text.includes(acctA.id) && !expB.text.includes(acctA.email), "acctB export leaked acctA PII");

        await ctx.http.patchJson(
          `/v1/accounts/${encodeURIComponent(acctA.id)}`,
          { state: "disabled" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        const disabledGdpr = await httpA.get(`/t/${ctx.tenant}/account/export`);
        ctx.assert.problem(disabledGdpr, 401, "MONACA_UNAUTHORIZED");
      } finally {
        if (roleId) await deleteResourceSafe(ctx.http, adminToken, `/v1/roles/${encodeURIComponent(roleId)}`);
        await deleteClientSafe(ctx, ctx.http, adminToken, tpClient.rowId);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acctA.id, acctA.email);
        await deleteAccountSafe(ctx, ctx.http, adminToken, acctB.id, acctB.email);
      }
    },
  },

  // =========================================================================
  // T4-S22: Scenario 22 — Production Telemetry & Resilience (F12, F42, F01)
  // =========================================================================
  {
    id: "T4-S22",
    name: "Scenario 22: Production Telemetry & Resilience — /readyz, W3C traceparent OTLP spans/metrics, 503/timeout resilience",
    featureId: "F42",
    reqId: "R11-02,R11-01",
    milestone: "M5",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["otlp"], devOverrides: true },
    async run(ctx: TestContext) {
      const otlp = ctx.mocks.get("otlp")!;
      await withOtlpTarget(ctx, async (baseUrl, http) => {
        // 2. /healthz + /readyz + W3C traceparent OTLP export
        const hz = await http.get("/healthz", { useJar: false });
        ctx.assert.equal(hz.status, 200, hz.text);
        const rz = await http.get("/readyz", { useJar: false });
        ctx.assert.equal(rz.status, 200, rz.text);
        ctx.assert.equal(asObj(rz.json, ctx, "readyz").status, "ok");

        const traceId = crypto.randomUUID().replace(/-/g, "").toLowerCase();
        const parentSpanId = crypto.randomUUID().replace(/-/g, "").slice(0, 16).toLowerCase();
        const traceparent = `00-${traceId}-${parentSpanId}-01`;

        const discRes = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, {
          useJar: false,
          headers: { traceparent },
        });
        ctx.assert.equal(discRes.status, 200, discRes.text);

        const basic = btoa(`monaca-admin:${ctx.adminSecret}`);
        const tokRes = await http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            scope: "monaca:admin",
            resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
          },
          { useJar: false, headers: { authorization: `Basic ${basic}`, traceparent } },
        );
        ctx.assert.equal(tokRes.status, 200, tokRes.text);
        const adminTok = String(asObj(tokRes.json, ctx).access_token ?? "");

        const traceData = await pollUntil(async () => {
          const r = await fetch(`${otlp.baseUrl}/__mock/otlp/traces?traceId=${traceId}`);
          const j = asObj(await r.json(), ctx, "otlp traces");
          return asArr(j.spans, ctx).length > 0 ? j : null;
        }, 6_000, 200, `OTLP traceId=${traceId}`);
        ctx.assert.ok(asArr(traceData.spans, ctx).length >= 1, "expected exported span for traceId");

        const metricsData = await pollUntil(async () => {
          const r = await fetch(`${otlp.baseUrl}/__mock/otlp/metrics`);
          const j = asObj(await r.json(), ctx, "otlp metrics");
          return asArr(j.batches, ctx).length > 0 ? j : null;
        }, 6_000, 200, "OTLP metric batches");
        ctx.assert.ok(asArr(metricsData.batches, ctx).length >= 1);

        // 3. Negative Outage Resilience: 503 unavailable then 5000ms timeout must never stall auth
        for (const scenario of [{ mode: "unavailable" }, { mode: "timeout", delayMs: 5_000 }]) {
          await otlp.setScenario(scenario);
          for (let i = 0; i < 3; i++) {
            const t0 = Date.now();
            const d = await http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
            ctx.assert.equal(d.status, 200);
            const t = await http.postForm(
              `/t/${ctx.tenant}/oauth2/token`,
              {
                grant_type: "client_credentials",
                scope: "monaca:admin",
                resource: `${process.env.MONACA_PUBLIC_BASE_URL ?? baseUrl}/v1`,
              },
              { useJar: false, headers: { authorization: `Basic ${basic}` } },
            );
            ctx.assert.equal(t.status, 200);
            const u = await http.bearerGet("/v1/usage", adminTok, { useJar: false });
            ctx.assert.equal(u.status, 200);
            const elapsed = Date.now() - t0;
            ctx.assert.ok(elapsed < 1_500, `OTLP fault ${scenario.mode} iter ${i} took ${elapsed}ms (>1500ms)`);
          }
        }

        // 4. Recovery: reset OTLP mock -> verified recovery batch + /healthz stays 200
        await otlp.setScenario({ mode: "ok", delayMs: 0 });
        const jwks = await http.get(`/t/${ctx.tenant}/.well-known/jwks.json`, { useJar: false });
        ctx.assert.equal(jwks.status, 200);
        await pollUntil(async () => {
          const reqs = await otlp.requests();
          return reqs.some((r) => r.verified === true) ? reqs : null;
        }, 6_000, 200, "OTLP recovery batch");

        const hzAfter = await http.get("/healthz", { useJar: false });
        ctx.assert.equal(hzAfter.status, 200);
      });
    },
  },

  // =========================================================================
  // T4-S23: Scenario 23 — Edge Survivability & Internal Hardening (F43, F44, F08)
  // =========================================================================
  {
    id: "T4-S23",
    name: "Scenario 23: Edge Survivability & Internal Hardening — direct server auth without gateway, boundary 404/502, mTLS",
    featureId: "F44",
    reqId: "R11-06,R11-05",
    milestone: "M5",
    tier: 4,
    kind: "positive",
    requires: {},
    async run(ctx: TestContext) {
      const direct = await resolveDirectServerHttp(ctx);
      const adminToken = await ctx.fixtures.getAdminToken(direct.http);
      const acct = await createAccount(ctx, direct.http, adminToken, "s23-edge");
      const client = await createClient(ctx, direct.http, adminToken, "s23-cli", { kind: "public" });

      try {
        // 1. Direct Server (Gateway Bypassed): discovery parity, full PKCE flow, userinfo, /v1/me, /v1/usage
        const oidcRes = await direct.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
        ctx.assert.equal(oidcRes.status, 200, oidcRes.text);
        const rfcRes = await direct.http.get(`/.well-known/oauth-authorization-server/t/${ctx.tenant}`, { useJar: false });
        ctx.assert.equal(rfcRes.status, 200, rfcRes.text);
        ctx.assert.equal(oidcRes.text, rfcRes.text, "OIDC and RFC 8414 discovery must be byte-identical");

        const userHttp = new HttpClient(direct.baseUrl);
        const flow = await runAuthCodeFlow(ctx, userHttp, {
          clientId: client.clientId,
          redirectUri: client.redirectUri,
          email: acct.email,
          password: acct.password,
        });
        const uiRes = await direct.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, flow.accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200, uiRes.text);
        ctx.assert.equal(asObj(uiRes.json, ctx).sub, acct.id);

        for (const path of ["/v1/me", "/v1/usage"]) {
          const res = await direct.http.bearerGet(path, adminToken, { useJar: false });
          ctx.assert.equal(res.status, 200, `direct ${path} failed: ${res.text}`);
        }

        // 2. Negative Gateway Boundary
        if (direct.isSeparate) {
          const directBff = await direct.http.get("/bff/session", { useJar: false });
          ctx.assert.equal(directBff.status, 404, "direct monaca-server must not host /bff/session");
          const directMcp = await direct.http.get("/mcp/demo", { useJar: false });
          ctx.assert.equal(directMcp.status, 404, "direct monaca-server must not host /mcp/demo");
        }

        const hasGateway = await ctx.http
          .get("/bff/session", { useJar: false })
          .then((r) => r.status !== 404)
          .catch(() => false);
        if (hasGateway) {
          for (const path of ["/internal/health", `/internal/tenants/${ctx.tenant}/jwks`, `/internal/audit?tenant=${ctx.tenant}`]) {
            const res = await ctx.http.get(path, {
              useJar: false,
              headers: { "x-monaca-internal-secret": ctx.internalSecret },
            });
            ctx.assert.ok(
              res.status === 404 || res.status === 403,
              `public gateway exposed ${path} with ${res.status}`,
            );
          }
        }

        const gwEntry = resolve(import.meta.dir, "../../../../apps/gateway/src/main.ts");
        if (existsSync(gwEntry)) {
          const gwPort = await getFreePort();
          const closedPort = await getFreePort();
          const gwUrl = `http://127.0.0.1:${gwPort}`;
          const gwProc = Bun.spawn(["bun", "run", gwEntry], {
            stdout: "pipe",
            stderr: "pipe",
            env: {
              ...process.env,
              MONACA_ENV: "dev",
              MONACA_GATEWAY_ADDR: `127.0.0.1:${gwPort}`,
              MONACA_PUBLIC_BASE_URL: gwUrl,
              MONACA_SERVER_URL: `http://127.0.0.1:${closedPort}`,
              MONACA_DEV_PROXY: "1",
              MONACA_INTERNAL_SECRET: ctx.internalSecret,
              MONACA_CONSOLE_CLIENT_SECRET: ctx.consoleSecret,
            },
          });
          try {
            await pollUntil(async () => {
              const r = await fetch(`${gwUrl}/healthz`).catch(() => null);
              return r && r.status === 200 ? r : null;
            }, 8_000, 150, "ephemeral gateway /healthz");

            const gwHttp = new HttpClient(gwUrl);
            const upRes = await gwHttp.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, { useJar: false });
            ctx.assert.problem(upRes, 502, "MONACA_UPSTREAM_UNAVAILABLE");
            ctx.assert.ok(!upRes.text.includes(ctx.internalSecret), "502 leaked internal secret");
            ctx.assert.ok(!upRes.text.includes("at "), "502 leaked stack trace");
          } finally {
            try {
              gwProc.kill();
            } catch {
              // ignore
            }
            await Promise.race([gwProc.exited.catch(() => {}), Bun.sleep(3_000)]);
          }
        }

        // 3. Internal mTLS Hardening (executes when MONACA_MTLS_CLIENT_CERT & KEY are configured)
        const mtls = loadMtlsMaterialOptional(ctx);
        if (mtls) {
          const hRes = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/health`, {
            cert: mtls.cert,
            key: mtls.key,
            ca: mtls.ca,
            headers: { "x-monaca-internal-secret": ctx.internalSecret },
          });
          ctx.assert.ok(hRes.ok && hRes.status === 200, "mTLS /internal/health must succeed");

          const jRes = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/tenants/${ctx.tenant}/jwks`, {
            cert: mtls.cert,
            key: mtls.key,
            ca: mtls.ca,
            headers: { "x-monaca-internal-secret": ctx.internalSecret },
          });
          ctx.assert.ok(jRes.ok && jRes.status === 200, "mTLS /internal/tenants/{t}/jwks must succeed");

          const evtId = `evt_${crypto.randomUUID().replace(/-/g, "").slice(0, 26)}`;
          const aRes = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/audit`, {
            method: "POST",
            cert: mtls.cert,
            key: mtls.key,
            ca: mtls.ca,
            headers: { "content-type": "application/json", "x-monaca-internal-secret": ctx.internalSecret },
            body: JSON.stringify({
              tenant: ctx.tenant,
              org: ctx.org,
              event: {
                id: evtId,
                at: new Date().toISOString(),
                action: "tool.invoked",
                actor_chain: [{ type: "tool", id: ctx.fixtures.prefix("s23-mtls") }],
                subject: { type: "tool", id: null },
                decision: "allow",
                payload: { scenario: "T4-S23" },
              },
            }),
          });
          ctx.assert.ok(aRes.ok && aRes.status === 201, "mTLS POST /internal/audit must return 201");

          // Negative mTLS rejections
          const noCert = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/health`, {
            ca: mtls.ca,
            headers: { "x-monaca-internal-secret": ctx.internalSecret },
          });
          ctx.assert.ok(!noCert.ok || noCert.status === 401 || noCert.status === 403, "no client cert must be rejected");

          const foreign = generateSelfSignedEcdsaCertPem("untrusted-foreign");
          const foreignRes = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/health`, {
            cert: foreign.certPem,
            key: foreign.keyPem,
            ca: mtls.ca,
            headers: { "x-monaca-internal-secret": ctx.internalSecret },
          });
          ctx.assert.ok(!foreignRes.ok || foreignRes.status === 401 || foreignRes.status === 403, "untrusted cert must be rejected");

          const tamperedRes = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/health`, {
            cert: tamperPemCertSignature(mtls.cert),
            key: mtls.key,
            ca: mtls.ca,
            headers: { "x-monaca-internal-secret": ctx.internalSecret },
          });
          ctx.assert.ok(!tamperedRes.ok || tamperedRes.status === 401 || tamperedRes.status === 403, "tampered cert must be rejected");

          const wrongSecret = await attemptMtlsRequest(`${mtls.internalBaseUrl}/internal/audit`, {
            method: "POST",
            cert: mtls.cert,
            key: mtls.key,
            ca: mtls.ca,
            headers: { "content-type": "application/json", "x-monaca-internal-secret": "wrong-secret" },
            body: "{malformed",
          });
          ctx.assert.ok(wrongSecret.ok && wrongSecret.status === 401, "wrong internal secret must return 401, not 422");
          if (wrongSecret.ok) {
            ctx.assert.equal(asObj(wrongSecret.json, ctx).monaca_error_code, "MONACA_UNAUTHORIZED");
          }
        }
      } finally {
        await deleteClientSafe(ctx, direct.http, adminToken, client.rowId);
        await deleteAccountSafe(ctx, direct.http, adminToken, acct.id, acct.email);
        await direct.cleanup();
      }
    },
  },

  // =========================================================================
  // T4-S24: Scenario 24 — Cloud KMS KEK & OIDC Conformance Baseline (F45, F48, F15)
  // =========================================================================
  {
    id: "T4-S24",
    name: "Scenario 24: Cloud KMS KEK & OIDC Conformance Baseline — Vault Transit rewrap, JWKS rotation, OIDC Basic/Config OP & negatives",
    featureId: "F45",
    reqId: "R11-04,R1-09,R1-06",
    milestone: "M5",
    tier: 4,
    kind: "positive",
    requires: { mocks: ["kms-vault"], cli: true },
    async run(ctx: TestContext) {
      const vault = ctx.mocks.get("kms-vault")!;
      const vaultHeaders = {
        "content-type": "application/json",
        "x-vault-token": "mock-vault-root-token",
      };
      const publicBaseUrl = process.env.MONACA_PUBLIC_BASE_URL ?? ctx.baseUrl;
      const vaultEnv = {
        MONACA_PUBLIC_BASE_URL: publicBaseUrl,
        MONACA_KEY_PROVIDER: "vault",
        MONACA_VAULT_ADDR: vault.baseUrl,
        MONACA_VAULT_TOKEN: "mock-vault-root-token",
        MONACA_VAULT_KEY: "monaca-kek",
      };
      const vaultTenant = await provisionVaultTenant(ctx, vault, vaultEnv);

      try {
        // 1. Spawn server with Vault Transit KEK & create confidential client + webhook under v1
        const srv1 = await spawnMonacaServer(ctx, vaultEnv);

        let clientRowId: string | undefined;
        let clientId = "";
        let clientSecret: string | undefined;
        let whId: string | undefined;
        let acctId: string | undefined;
        let acctEmail = "";

        try {
          const http1 = new HttpClient(srv1.url);
          const admin1 = await vaultTenant.getAdminToken(http1);
          const client = await createClient(ctx, http1, admin1, "s24-oidc", { kind: "confidential" });
          clientRowId = client.rowId;
          clientId = client.clientId;
          clientSecret = client.clientSecret;

          const whRes = await http1.postJson(
            "/v1/webhooks",
            { url: "https://example.invalid/s24", events: ["account.created"] },
            { useJar: false, headers: adminHeaders(admin1) },
          );
          ctx.assert.equal(whRes.status, 201, whRes.text);
          whId = String(asObj(whRes.json, ctx).id ?? "");
        } finally {
          await srv1.stop();
        }

        // 2. Rotate Vault key -> v2, run monaca-server rewrap on isolated Vault tenant, enforce minDecryptionVersion=2, restart server
        const vRot = await fetch(`${vault.baseUrl}/v1/transit/keys/monaca-kek/rotate`, {
          method: "POST",
          headers: { "x-vault-token": "mock-vault-root-token" },
        });
        ctx.assert.equal(vRot.status, 204);

        const rw = await vaultTenant.rewrap();
        ctx.assert.equal(rw.exitCode, 0, `monaca-server rewrap failed: ${rw.stderr || rw.stdout}`);

        await vault.setScenario({ minDecryptionVersion: { "monaca-kek": 2 } });
        const srv2 = await spawnMonacaServer(ctx, vaultEnv);

        const http2 = new HttpClient(srv2.url);
        let admin2 = "";
        try {
          admin2 = await vaultTenant.getAdminToken(http2);

          const whList = await http2.bearerGet("/v1/webhooks", admin2, { useJar: false });
          ctx.assert.equal(whList.status, 200, `v1 webhook list after rewrap failed: ${whList.text}`);
          if (whId) ctx.assert.includes(whList.text, whId);

          // 3. OIDC Basic/Config OP + ES256 JWKS Rotation on srv2
          const discRes = await http2.get(`/t/${vaultTenant.slug}/.well-known/openid-configuration`, { useJar: false });
          ctx.assert.equal(discRes.status, 200, discRes.text);
          const disc = asObj(discRes.json, ctx, "discovery");
          const issuer = String(disc.issuer);
          const jwksUri = String(disc.jwks_uri);
          const jwksPath = new URL(jwksUri, srv2.url).pathname;
          const remoteJwks = createRemoteJWKSet(new URL(jwksPath, srv2.url));

          const acct = await createAccount(ctx, http2, admin2, "s24-user", {
            displayName: "OIDC Vault User",
            org: vaultTenant.org,
          });
          acctId = acct.id;
          acctEmail = acct.email;

          const userHttp = new HttpClient(srv2.url);
          const flow = await runAuthCodeFlow(ctx, userHttp, {
            tenant: vaultTenant.slug,
            clientId,
            clientSecret,
            redirectUri: DEFAULT_REDIRECT_URI,
            email: acct.email,
            password: acct.password,
            scope: "openid profile email",
            maxAge: "300",
          });
          ctx.assert.ok(flow.idToken, "expected id_token");
          const verifiedId = await jwtVerify(flow.idToken, remoteJwks, {
            issuer,
            audience: clientId,
            algorithms: ["ES256"],
          });
          const idClaims = verifiedId.payload as Record<string, unknown>;
          ctx.assert.equal(idClaims.nonce, flow.nonce, "nonce mismatch");
          ctx.assert.equal(typeof idClaims.auth_time, "number", "auth_time required for max_age=300");
          const expectedAtHash = base64UrlEncode(
            createHash("sha256").update(flow.accessToken, "ascii").digest().subarray(0, 16),
          );
          ctx.assert.equal(idClaims.at_hash, expectedAtHash, "at_hash mismatch");

          const uiRes = await http2.bearerGet(`/t/${vaultTenant.slug}/oauth2/userinfo`, flow.accessToken, { useJar: false });
          ctx.assert.equal(uiRes.status, 200, uiRes.text);
          const ui = asObj(uiRes.json, ctx);
          ctx.assert.equal(ui.sub, idClaims.sub);
          ctx.assert.equal(ui.email, acct.email);

          // Rotate signing key -> verify old & new kid both verify during overlap
          const oldKid = String(decodeProtectedHeader(flow.accessToken).kid ?? "");
          const skRot = await http2.postJson(
            "/v1/signing-keys/rotate",
            {},
            { useJar: false, headers: adminHeaders(admin2) },
          );
          ctx.assert.ok(skRot.status === 200 || skRot.status === 201, `signing-keys rotate failed: ${skRot.text}`);

          const adminAfter = await vaultTenant.getAdminToken(http2);
          const newKid = String(decodeProtectedHeader(adminAfter).kid ?? "");
          ctx.assert.notEqual(newKid, oldKid, "rotated signing key must emit new kid");

          const refreshedJwks = createRemoteJWKSet(new URL(jwksPath, srv2.url));
          await jwtVerify(flow.idToken, refreshedJwks, { issuer, audience: clientId, algorithms: ["ES256"] });
          await jwtVerify(adminAfter, refreshedJwks, { issuer, algorithms: ["ES256"] });

          // 4a. Negative OIDC checks
          const pkce = generatePkce();
          const promptNoneRes = await new HttpClient(srv2.url).get(
            `/t/${vaultTenant.slug}/oauth2/authorize?${new URLSearchParams({
              client_id: clientId,
              redirect_uri: DEFAULT_REDIRECT_URI,
              response_type: "code",
              scope: "openid",
              state: "st-pnone",
              prompt: "none",
              code_challenge: pkce.challenge,
              code_challenge_method: "S256",
            }).toString()}`,
          );
          ctx.assert.equal(promptNoneRes.status, 302);
          ctx.assert.equal(new URL(promptNoneRes.location!, srv2.url).searchParams.get("error"), "login_required");

          const replayCode = await http2.postForm(
            `/t/${vaultTenant.slug}/oauth2/token`,
            {
              grant_type: "authorization_code",
              code: flow.code,
              redirect_uri: DEFAULT_REDIRECT_URI,
              code_verifier: flow.verifier,
            },
            { useJar: false, headers: { authorization: `Basic ${btoa(`${clientId}:${clientSecret ?? ""}`)}` } },
          );
          ctx.assert.tokenError(replayCode, 400, "invalid_grant");

          const badRedir = await http2.get(
            `/t/${vaultTenant.slug}/oauth2/authorize?${new URLSearchParams({
              client_id: clientId,
              redirect_uri: "https://evil.example.invalid/cb",
              response_type: "code",
              scope: "openid",
              state: "st-bad",
              code_challenge: pkce.challenge,
              code_challenge_method: "S256",
            }).toString()}`,
            { useJar: false },
          );
          ctx.assert.problem(badRedir, 400, "MONACA_INVALID_REQUEST");
          ctx.assert.equal(badRedir.location, null, "unregistered redirect_uri must never redirect");

          const algNoneJwt = `${base64UrlEncode(JSON.stringify({ alg: "none", typ: "at+jwt" }))}.${base64UrlEncode(
            JSON.stringify({
              iss: issuer,
              sub: acct.id,
              aud: `${publicBaseUrl}/v1`,
              exp: Math.floor(Date.now() / 1000) + 300,
            }),
          )}.`;
          ctx.assert.bearerChallenge(
            await http2.bearerGet(`/t/${vaultTenant.slug}/oauth2/userinfo`, algNoneJwt, { useJar: false }),
            401,
            "invalid_token",
          );

          const { privateKey: foreignKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
          const foreignJwt = await new SignJWT({ sub: acct.id, scope: "openid" })
            .setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: "logto-old" })
            .setIssuer("https://auth.lincube.top/oidc")
            .setAudience(`${publicBaseUrl}/v1`)
            .setIssuedAt()
            .setExpirationTime("5m")
            .setJti(crypto.randomUUID())
            .sign(foreignKey);
          ctx.assert.problem(await http2.bearerGet("/v1/me", foreignJwt, { useJar: false }), 401, "MONACA_UNAUTHORIZED");

          // 4b. Negative Vault GCM tamper / wrong AAD
          const ctxA = Buffer.from(`tenant:${vaultTenant.slug}`, "utf8").toString("base64");
          const ctxB = Buffer.from("tenant:wrong", "utf8").toString("base64");
          const encRes = await fetch(`${vault.baseUrl}/v1/transit/encrypt/monaca-kek`, {
            method: "POST",
            headers: vaultHeaders,
            body: JSON.stringify({ plaintext: Buffer.from("secret").toString("base64"), context: ctxA }),
          });
          ctx.assert.equal(encRes.status, 200);
          const ct = String(asObj(asObj(await encRes.json(), ctx).data, ctx).ciphertext);
          const parts = ct.split(":");
          const rawBuf = Buffer.from(parts[2]!, "base64");
          rawBuf[rawBuf.length - 1] = rawBuf[rawBuf.length - 1]! ^ 0x01;
          const tamperedCt = `${parts[0]}:${parts[1]}:${rawBuf.toString("base64")}`;

          const decTamper = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
            method: "POST",
            headers: vaultHeaders,
            body: JSON.stringify({ ciphertext: tamperedCt, context: ctxA }),
          });
          ctx.assert.equal(decTamper.status, 400);

          const decWrongAad = await fetch(`${vault.baseUrl}/v1/transit/decrypt/monaca-kek`, {
            method: "POST",
            headers: vaultHeaders,
            body: JSON.stringify({ ciphertext: ct, context: ctxB }),
          });
          ctx.assert.equal(decWrongAad.status, 400);
        } finally {
          if (admin2) {
            await deleteClientSafe(ctx, http2, admin2, clientRowId);
            if (whId) {
              await deleteResourceSafe(http2, admin2, `/v1/webhooks/${encodeURIComponent(whId)}`);
            }
            await deleteAccountSafe(ctx, http2, admin2, acctId, acctEmail);
          }
          await srv2.stop();
        }

        // 4c. Negative: Sealed Vault refuses server startup (exitCode !== 0)
        await vault.setScenario({ sealed: true });
        const failStart = await expectServerStartFailure(ctx, vaultEnv);
        ctx.assert.notEqual(failStart.exitCode, 0, "sealed Vault must fail-closed on server startup");
      } finally {
        await vaultTenant.archive();
      }
    },
  },
];
