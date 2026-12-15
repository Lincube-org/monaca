import type { MockHandle, MockRequestRecord } from "../../../mocks/types.ts";
import { generatePkce } from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

const DEFAULT_REDIRECT_URI = "http://localhost:5173/bff/callback";
const STRONG_PASSWORD = "Monaca-E2E-Pass!2026";

function adminHeaders(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

function asRecord(ctx: TestContext, value: unknown, label: string): Record<string, unknown> {
  ctx.assert.ok(
    value !== null && typeof value === "object" && !Array.isArray(value),
    `${label}: expected JSON object`,
  );
  return value as Record<string, unknown>;
}

function asArray(ctx: TestContext, value: unknown, label: string): unknown[] {
  ctx.assert.ok(Array.isArray(value), `${label}: expected JSON array`);
  return value;
}

function decodeJwtPayload(ctx: TestContext, token: unknown, label = "JWT"): Record<string, unknown> {
  ctx.assert.ok(typeof token === "string", `${label}: expected string JWT`);
  const parts = token.split(".");
  ctx.assert.equal(parts.length, 3, `${label}: expected 3 JWT segments`);
  const payloadStr = Buffer.from(parts[1]!, "base64url").toString("utf8");
  return asRecord(ctx, JSON.parse(payloadStr) as unknown, `${label} payload`);
}

function extractQueryParam(location: string, param: string, baseUrl: string): string | null {
  try {
    return new URL(location, baseUrl).searchParams.get(param);
  } catch {
    return null;
  }
}

async function beginAuthorize(
  ctx: TestContext,
  opts: {
    clientId: string;
    redirectUri?: string;
    scope?: string;
    org?: string;
    http?: HttpClient;
  },
): Promise<{ iid: string; verifier: string; clientId: string; redirectUri: string }> {
  const client = opts.http ?? ctx.http;
  const clientId = opts.clientId;
  const redirectUri = opts.redirectUri ?? DEFAULT_REDIRECT_URI;
  const pkce = generatePkce();
  const state = `st-${crypto.randomUUID().slice(0, 8)}`;
  const nonce = `n-${crypto.randomUUID().slice(0, 8)}`;
  const qs = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: opts.scope ?? "openid profile email offline_access",
    state,
    nonce,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: opts.org ?? ctx.org,
    resource: `${ctx.baseUrl}/v1`,
  });
  const res = await client.get(`/t/${ctx.tenant}/oauth2/authorize?${qs.toString()}`);
  ctx.assert.equal(res.status, 302, `authorize expected 302, got ${res.status}: ${res.text}`);
  ctx.assert.ok(res.location, "authorize missing Location header");
  const iid = extractQueryParam(res.location, "interaction", ctx.baseUrl);
  ctx.assert.ok(iid, `authorize Location missing interaction param: ${res.location}`);
  return { iid, verifier: pkce.verifier, clientId, redirectUri };
}

async function exchangeAuthCode(
  ctx: TestContext,
  opts: {
    code: string;
    verifier: string;
    clientId: string;
    clientSecret?: string;
    redirectUri?: string;
  },
): Promise<{
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  claims: Record<string, unknown>;
  body: Record<string, unknown>;
}> {
  const clientId = opts.clientId;
  const redirectUri = opts.redirectUri ?? DEFAULT_REDIRECT_URI;
  const headers: Record<string, string> = {};
  if (opts.clientSecret !== undefined) {
    headers.authorization = `Basic ${btoa(`${clientId}:${opts.clientSecret}`)}`;
  }

  const res = await ctx.http.postForm(
    `/t/${ctx.tenant}/oauth2/token`,
    {
      grant_type: "authorization_code",
      code: opts.code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: opts.verifier,
    },
    { useJar: false, headers },
  );
  ctx.assert.equal(res.status, 200, `token exchange expected 200, got ${res.status}: ${res.text}`);
  const body = asRecord(ctx, res.json, "token response");
  ctx.assert.ok(typeof body.access_token === "string", "token response missing access_token");
  ctx.assert.ok(typeof body.id_token === "string", "token response missing id_token");
  const claims = decodeJwtPayload(ctx, body.id_token, "id_token");
  return {
    accessToken: body.access_token,
    idToken: body.id_token,
    refreshToken: typeof body.refresh_token === "string" ? body.refresh_token : undefined,
    claims,
    body,
  };
}

async function passwordSignIn(
  ctx: TestContext,
  identifier: string,
  password: string,
  opts: { clientId: string; clientSecret?: string; scope?: string; org?: string; http?: HttpClient },
): Promise<{
  accessToken: string;
  idToken: string;
  refreshToken?: string;
  claims: Record<string, unknown>;
}> {
  const client = opts.http ?? ctx.http;
  const auth = await beginAuthorize(ctx, opts);
  const signInRes = await client.postJson(
    `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in`,
    { identifier, password },
  );
  ctx.assert.equal(signInRes.status, 200, `sign-in expected 200, got ${signInRes.status}: ${signInRes.text}`);
  const signInBody = asRecord(ctx, signInRes.json, "sign-in response");
  ctx.assert.ok(typeof signInBody.redirect_to === "string", "sign-in missing redirect_to");
  const code = extractQueryParam(signInBody.redirect_to, "code", ctx.baseUrl);
  ctx.assert.ok(code, `sign-in redirect_to missing code: ${signInBody.redirect_to}`);
  return exchangeAuthCode(ctx, {
    code,
    verifier: auth.verifier,
    clientId: auth.clientId,
    clientSecret: opts.clientSecret,
    redirectUri: auth.redirectUri,
  });
}

async function runSocialBrowserFlow(
  ctx: TestContext,
  connectorId: string,
  opts: { clientId: string; scope?: string; http?: HttpClient },
): Promise<{
  callbackRes: HttpResponse;
  redirectTo: string;
  verifier: string;
  clientId: string;
  redirectUri: string;
}> {
  const client = opts.http ?? ctx.http;
  const auth = await beginAuthorize(ctx, opts);
  const startRes = await client.get(
    `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth.iid)}`,
  );
  ctx.assert.equal(startRes.status, 302, `connector authorize expected 302, got ${startRes.status}: ${startRes.text}`);
  ctx.assert.ok(startRes.location, "connector authorize missing Location");

  const providerRes = await client.get(startRes.location, { useJar: false });
  ctx.assert.equal(providerRes.status, 302, `social mock authorize expected 302, got ${providerRes.status}: ${providerRes.text}`);
  ctx.assert.ok(providerRes.location, "social mock authorize missing Location");

  const callbackRes = await client.get(providerRes.location);
  return {
    callbackRes,
    redirectTo: callbackRes.location ?? "",
    verifier: auth.verifier,
    clientId: auth.clientId,
    redirectUri: auth.redirectUri,
  };
}

async function pollMockRequests(
  mock: MockHandle,
  filter: { provider?: string; action?: string; limit?: number },
  predicate: (items: MockRequestRecord[]) => boolean,
  // Delivery is asynchronous: the outbox sender polls on an interval, so a record can take a
  // full tick plus one transport round trip to appear. 15 s covers the 5 s production interval
  // with room for a retry.
  timeoutMs = 15000,
): Promise<MockRequestRecord[]> {
  const deadline = Date.now() + timeoutMs;
  let last: MockRequestRecord[] = [];
  while (Date.now() < deadline) {
    last = await mock.requests(filter);
    if (predicate(last)) {
      return last;
    }
    await Bun.sleep(100);
  }
  return last;
}

async function createAccount(
  ctx: TestContext,
  adminToken: string,
  label: string,
  opts: { password?: string; joinOrg?: boolean; customAttributes?: Record<string, unknown> } = {},
): Promise<{ accountId: string; email: string; password: string }> {
  const email = ctx.fixtures.email(label);
  const password = opts.password ?? STRONG_PASSWORD;
  const payload: Record<string, unknown> = {
    email,
    display_name: `E2E ${label}`,
    password,
  };
  if (opts.customAttributes !== undefined) {
    payload.custom_attributes = opts.customAttributes;
  }
  const res = await ctx.http.postJson("/v1/accounts", payload, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  ctx.assert.equal(res.status, 201, `POST /v1/accounts expected 201, got ${res.status}: ${res.text}`);
  const body = asRecord(ctx, res.json, "created account");
  const accountId = String(body.id ?? "");
  ctx.assert.ok(accountId.startsWith("acc_"), `expected acc_ id, got ${accountId}`);

  if (opts.joinOrg ?? true) {
    const memberRes = await ctx.http.postJson(
      `/v1/orgs/${encodeURIComponent(ctx.org)}/members`,
      { account_id: accountId, role: "member" },
      { useJar: false, headers: adminHeaders(adminToken) },
    );
    ctx.assert.equal(memberRes.status, 201, `add org member expected 201, got ${memberRes.status}: ${memberRes.text}`);
  }
  return { accountId, email, password };
}

async function deleteAccountSafe(
  ctx: TestContext,
  adminToken: string,
  accountId: string | undefined,
  email: string | undefined,
): Promise<void> {
  if (!accountId || !email) return;
  ctx.fixtures.assertNotProtected(email);
  await ctx.http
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
): Promise<void> {
  if (!accountId) return;
  let email = fallbackEmail;
  if (!email) {
    const getRes = await ctx.http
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
  await deleteAccountSafe(ctx, adminToken, accountId, email);
}

async function findAndDeleteAccountByEmail(
  ctx: TestContext,
  adminToken: string,
  email: string,
): Promise<void> {
  ctx.fixtures.assertNotProtected(email);
  const res = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(email)}`, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  if (res.status !== 200 || !res.json || typeof res.json !== "object") return;
  const items = (res.json as { items?: Array<{ id?: string; email?: string }> }).items ?? [];
  for (const item of items) {
    if (item.email?.toLowerCase() === email.toLowerCase() && item.id) {
      await deleteAccountSafe(ctx, adminToken, item.id, item.email);
    }
  }
}

async function deleteConnectorSafe(ctx: TestContext, adminToken: string, connectorId: string): Promise<void> {
  await ctx.http
    .delete(`/v1/connectors/${encodeURIComponent(connectorId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function deleteRoleSafe(ctx: TestContext, adminToken: string, roleId: string | undefined): Promise<void> {
  if (!roleId) return;
  await ctx.http
    .delete(`/v1/roles/${encodeURIComponent(roleId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function deleteGroupSafe(ctx: TestContext, adminToken: string, groupId: string | undefined): Promise<void> {
  if (!groupId) return;
  await ctx.http
    .delete(`/v1/groups/${encodeURIComponent(groupId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function deleteClientSafe(ctx: TestContext, adminToken: string, clientRowId: string | undefined): Promise<void> {
  if (!clientRowId) return;
  ctx.fixtures.assertNotProtected(clientRowId);
  await ctx.http
    .delete(`/v1/clients/${encodeURIComponent(clientRowId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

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
        return asRecord(ctx, res.json, "sms-connector snapshot");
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
        return asRecord(ctx, res.json, "email-connector snapshot");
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

async function ensurePhoneEnabledOrSkip(ctx: TestContext): Promise<void> {
  // ADR-0005 §4 made phone sign-in a real tenant switch rather than an ADR exclusion, so the
  // tests enable it themselves instead of skipping. The snapshot helper restores whatever the
  // tenant had, so a live tenant is never left changed.
  const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
  await ctx.http.patchJson(
    "/v1/sign-in-experience",
    { phone_sign_in_enabled: true, sign_up_identifiers: ["email", "phone"] },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
}

/// Enable phone sign-in and point the SMS route at the mock, restoring both afterwards.
async function withPhoneChannel(
  ctx: TestContext,
  adminToken: string,
  mockBaseUrl: string,
  fn: () => Promise<void>,
): Promise<void> {
  const before = await ctx.http.get("/v1/sign-in-experience", { useJar: false });
  const experience = asRecord(ctx, before.json, "sign-in-experience");
  await ctx.fixtures.withSnapshot(
    {
      label: "phone-sign-in",
      get: async () => experience,
      restore: async (snap) => {
        await ctx.http.patchJson(
          "/v1/sign-in-experience",
          {
            phone_sign_in_enabled: snap.phone_sign_in_enabled ?? false,
            sign_up_identifiers: snap.sign_up_identifiers,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
      },
    },
    async () => {
      await ensurePhoneEnabledOrSkip(ctx);
      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patchSms = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "aliyun_sms",
            endpoint: mockBaseUrl,
            from_address: "Monaca",
            secret: "LTAI_test_key:test_aliyun_secret",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(
          patchSms.status,
          200,
          `PATCH /v1/sms-connector expected 200, got ${patchSms.status}: ${patchSms.text}`,
        );
        await fn();
      });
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

function getMockOrFail(ctx: TestContext, name: "china-social" | "china-messaging" | "ldap"): MockHandle {
  const handle = ctx.mocks.get(name);
  ctx.assert.ok(handle, `Mock "${name}" was not started by runner`);
  return handle;
}

let clientSeq = 0;

function makeShortClientId(ctx: TestContext, label: string): string {
  clientSeq += 1;
  const runTag = ctx.fixtures.runId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(-6) || "e2e001";
  const uniq = `${clientSeq.toString(36)}${crypto.randomUUID().replace(/-/g, "").slice(0, 4)}`.slice(0, 6);
  const cleanLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 14)
    .replace(/-+$/g, "");
  return cleanLabel.length > 0 ? `s-${runTag}-${cleanLabel}-${uniq}` : `s-${runTag}-${uniq}`;
}

function makeShortConnectorId(ctx: TestContext, label: string): string {
  const runTag = ctx.fixtures.runId.toLowerCase().replace(/[^a-z0-9]/g, "").slice(-8) || "e2e";
  const safeLabel = label
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-+|-+$/g, "");
  const prefix = `s-${runTag}-`;
  const maxLabelLen = 28 - prefix.length;
  const tail = safeLabel.slice(0, maxLabelLen).replace(/-+$/g, "") || crypto.randomUUID().slice(0, 6);
  return `${prefix}${tail}`;
}

async function createClient(
  ctx: TestContext,
  adminToken: string,
  label: string,
  opts: { kind?: "public" | "confidential"; scopes?: string[] } = {},
): Promise<{ rowId: string; clientId: string; clientSecret?: string }> {
  const clientId = makeShortClientId(ctx, label);
  ctx.fixtures.assertNotProtected(clientId);
  const res = await ctx.http.postJson(
    "/v1/clients",
    {
      client_id: clientId,
      name: `E2E ${label}`,
      kind: opts.kind ?? "public",
      redirect_uris: [DEFAULT_REDIRECT_URI],
      scopes: opts.scopes ?? ["openid", "profile", "email", "offline_access"],
    },
    { useJar: false, headers: adminHeaders(adminToken) },
  );
  ctx.assert.equal(res.status, 201, `create client expected 201, got ${res.status}: ${res.text}`);
  const body = asRecord(ctx, res.json, "created client");
  const rowId = String(body.id ?? "");
  ctx.assert.ok(rowId.startsWith("cli_"), `expected cli_ id, got ${rowId}`);
  const clientSecret = typeof body.client_secret === "string" ? body.client_secret : undefined;
  return { rowId, clientId, clientSecret };
}

async function createScopeClient(
  ctx: TestContext,
  adminToken: string,
  label: string,
  scopes: string[],
): Promise<{ rowId: string; clientId: string }> {
  const created = await createClient(ctx, adminToken, label, { kind: "public", scopes });
  return { rowId: created.rowId, clientId: created.clientId };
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

export const tests: TestCase[] = [
  // =========================================================================
  // F34 — China Social Providers (R2-03)
  // =========================================================================
  {
    id: "T1-F34-01",
    name: "WeChat QR (wechat_qr) preset sign-in & JIT account creation",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "wxqr");
      const email = ctx.fixtures.email("wxqr");
      const openid = `oid_wxqr_${crypto.randomUUID().slice(0, 8)}`;
      let clientRowId: string | undefined;
      let createdSub: string | undefined;
      let createdEmail: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f34-01");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "wechat_qr",
            openid,
            unionid: `uid_${openid}`,
            email,
            email_verified: true,
            name: "WeChat QR User",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "social seed expected 200");

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "wechat_qr",
            display_name: "WeChat QR",
            link_policy: "auto_link_verified_email",
            client_id: "wx_cid",
            client_secret: "wx_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create wechat_qr expected 201, got ${createConn.status}: ${createConn.text}`);

        const flow = await runSocialBrowserFlow(ctx, connectorId, { clientId: client.clientId });
        ctx.assert.equal(flow.callbackRes.status, 302, `callback expected 302, got ${flow.callbackRes.status}: ${flow.callbackRes.text}`);
        const code = extractQueryParam(flow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code, `callback redirect missing code: ${flow.redirectTo}`);

        const tokens = await exchangeAuthCode(ctx, { code, verifier: flow.verifier, clientId: flow.clientId });
        createdSub = typeof tokens.claims.sub === "string" ? tokens.claims.sub : undefined;
        createdEmail = typeof tokens.claims.email === "string" ? tokens.claims.email : undefined;
        ctx.assert.ok(createdSub && createdSub.startsWith("acc_"), "wechat_qr JIT id_token must carry acc_ sub");

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tokens.accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200, "userinfo expected 200");
        const ui = asRecord(ctx, uiRes.json, "userinfo");
        ctx.assert.equal(ui.sub, createdSub, "userinfo sub mismatch");
        if (typeof ui.email === "string" && createdEmail !== undefined) {
          ctx.assert.equal(ui.email, createdEmail, "userinfo email mismatch");
        }

        const reqs = await mock.requests({ provider: "wechat_qr" });
        const actions = reqs.map((r) => r.meta?.action);
        ctx.assert.includesItem(actions, "authorize", "mock missing wechat_qr authorize");
        ctx.assert.includesItem(actions, "token", "mock missing wechat_qr token");
        ctx.assert.includesItem(actions, "userinfo", "mock missing wechat_qr userinfo");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountByIdLookup(ctx, adminToken, createdSub, createdEmail);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F34-02",
    name: "WeChat MP (wechat_mp) preset sign-in with snsapi_userinfo",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "wxmp");
      const email = ctx.fixtures.email("wxmp");
      let clientRowId: string | undefined;
      let createdSub: string | undefined;
      let createdEmail: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f34-02");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "wechat_mp",
            scope: "snsapi_userinfo",
            email,
            email_verified: true,
            name: "WeChat MP User",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "social seed expected 200");

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "wechat_mp",
            display_name: "WeChat MP",
            link_policy: "auto_link_verified_email",
            client_id: "wxmp_cid",
            client_secret: "wxmp_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create wechat_mp expected 201, got ${createConn.status}: ${createConn.text}`);

        const flow = await runSocialBrowserFlow(ctx, connectorId, { clientId: client.clientId });
        ctx.assert.equal(flow.callbackRes.status, 302, `callback expected 302, got ${flow.callbackRes.status}`);
        const code = extractQueryParam(flow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code, "callback missing code");

        const tokens = await exchangeAuthCode(ctx, { code, verifier: flow.verifier, clientId: flow.clientId });
        createdSub = typeof tokens.claims.sub === "string" ? tokens.claims.sub : undefined;
        createdEmail = typeof tokens.claims.email === "string" ? tokens.claims.email : undefined;
        ctx.assert.ok(createdSub && createdSub.startsWith("acc_"), "wechat_mp JIT id_token must carry acc_ sub");

        const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tokens.accessToken, { useJar: false });
        ctx.assert.equal(uiRes.status, 200, "userinfo expected 200");
        const ui = asRecord(ctx, uiRes.json, "userinfo");
        ctx.assert.equal(ui.sub, createdSub, "userinfo sub mismatch");
        ctx.assert.ok(typeof ui.name === "string" && ui.name.length > 0, "userinfo missing name");
        if (typeof ui.email === "string" && createdEmail !== undefined) {
          ctx.assert.equal(ui.email, createdEmail, "userinfo email mismatch");
        }

        const reqs = await mock.requests({ provider: "wechat_mp" });
        const authReq = reqs.find((r) => r.meta?.action === "authorize");
        ctx.assert.ok(authReq, "mock did not record wechat_mp authorize");
        ctx.assert.ok(
          (authReq.query.scope ?? "").includes("snsapi_userinfo"),
          `expected snsapi_userinfo scope, got ${String(authReq.query.scope)}`,
        );
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountByIdLookup(ctx, adminToken, createdSub, createdEmail);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F34-03",
    name: "Feishu (feishu) preset two-step app_access_token + OIDC user token",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "feishu");
      const email = ctx.fixtures.email("feishu");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f34-03");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "feishu",
            email,
            email_verified: true,
            name: "Feishu Tester",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "social seed expected 200");

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "feishu",
            display_name: "Feishu",
            link_policy: "auto_link_verified_email",
            client_id: "fs_cid",
            client_secret: "fs_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create feishu expected 201, got ${createConn.status}`);

        const flow = await runSocialBrowserFlow(ctx, connectorId, { clientId: client.clientId });
        ctx.assert.equal(flow.callbackRes.status, 302, "feishu callback expected 302");
        const code = extractQueryParam(flow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code, "feishu callback missing code");

        const tokens = await exchangeAuthCode(ctx, { code, verifier: flow.verifier, clientId: flow.clientId });
        ctx.assert.equal(tokens.claims.email, email, "feishu id_token email mismatch");

        const reqs = await mock.requests({ provider: "feishu" });
        const tokenReq = reqs.find((r) => r.meta?.action === "token");
        const userinfoReq = reqs.find((r) => r.meta?.action === "userinfo");
        ctx.assert.ok(tokenReq?.verified === true, "feishu token call must be verified");
        ctx.assert.ok(userinfoReq?.verified === true, "feishu userinfo call must be verified");
        const appTokReq = reqs.find((r) => r.meta?.action === "app_token");
        if (appTokReq) {
          ctx.assert.equal(appTokReq.verified, true, "feishu app_token must be verified");
        }
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F34-04",
    name: "WeCom (wecom) preset corp token + getuserinfo + getuserdetail",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "wecom");
      const email = ctx.fixtures.email("wecom");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f34-04");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "wecom",
            external: false,
            email,
            email_verified: true,
            name: "WeCom Staff",
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "social seed expected 200");

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "wecom",
            display_name: "WeCom",
            link_policy: "auto_link_verified_email",
            client_id: "wc_corp",
            client_secret: "wc_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create wecom expected 201, got ${createConn.status}`);

        const flow = await runSocialBrowserFlow(ctx, connectorId, { clientId: client.clientId });
        ctx.assert.equal(flow.callbackRes.status, 302, "wecom callback expected 302");
        const code = extractQueryParam(flow.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code, "wecom callback missing code");

        const tokens = await exchangeAuthCode(ctx, { code, verifier: flow.verifier, clientId: flow.clientId });
        ctx.assert.equal(tokens.claims.email, email, "wecom id_token email mismatch");

        const reqs = await mock.requests({ provider: "wecom" });
        const actions = reqs.map((r) => r.meta?.action);
        ctx.assert.includesItem(actions, "authorize", "missing wecom authorize");
        ctx.assert.includesItem(actions, "token", "missing wecom token");
        ctx.assert.includesItem(actions, "userinfo", "missing wecom userinfo");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F34-05",
    name: "DingTalk (dingtalk) preset with confirm_link and create_new_only policies",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connConfirm = makeShortConnectorId(ctx, "dt-confirm");
      const connCreate = makeShortConnectorId(ctx, "dt-create");
      const acct = await createAccount(ctx, adminToken, "dt-existing");
      const newEmail = ctx.fixtures.email("dt-new");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f34-05");
        clientRowId = client.rowId;

        // (a) confirm_link on existing account
        const seed1 = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "dingtalk",
            email: acct.email,
            email_verified: true,
            name: "DingTalk Existing",
          },
          { useJar: false },
        );
        ctx.assert.equal(seed1.status, 200, "social seed 1 expected 200");
        const r1 = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connConfirm,
            provider: "dingtalk",
            display_name: "DingTalk Confirm",
            link_policy: "confirm_link",
            client_id: "dt_cid_1",
            client_secret: "dt_sec_1",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(r1.status, 201, "create dingtalk confirm_link expected 201");

        const flow1 = await runSocialBrowserFlow(ctx, connConfirm, { clientId: client.clientId });
        ctx.assert.equal(flow1.callbackRes.status, 302, "confirm_link callback expected 302");
        const linkToken = extractQueryParam(flow1.redirectTo, "social_link", ctx.baseUrl);
        ctx.assert.ok(linkToken, `expected social_link in ${flow1.redirectTo}`);

        const details = await ctx.http.get(`/t/${ctx.tenant}/social/link/${encodeURIComponent(linkToken)}`);
        ctx.assert.equal(details.status, 200, "GET social link details expected 200");
        const detailsBody = asRecord(ctx, details.json, "social link details");
        ctx.assert.equal(detailsBody.email, acct.email, "social link email mismatch");

        const confirmRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/social/link/${encodeURIComponent(linkToken)}/confirm`,
          {},
        );
        let confirmRedirect = confirmRes.location ?? "";
        if (confirmRes.status === 200 && confirmRes.json && typeof confirmRes.json === "object") {
          const rto = (confirmRes.json as { redirect_to?: unknown }).redirect_to;
          if (typeof rto === "string") confirmRedirect = rto;
        } else {
          ctx.assert.equal(confirmRes.status, 302, `confirm expected 302 or 200, got ${confirmRes.status}`);
        }
        const code1 = extractQueryParam(confirmRedirect, "code", ctx.baseUrl);
        ctx.assert.ok(code1, `confirm missing auth code: ${confirmRedirect}`);
        const tok1 = await exchangeAuthCode(ctx, { code: code1, verifier: flow1.verifier, clientId: flow1.clientId });
        ctx.assert.equal(tok1.claims.email, acct.email, "confirmed link id_token email mismatch");

        // (b) create_new_only for brand-new email
        const seed2 = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          {
            provider: "dingtalk",
            email: newEmail,
            email_verified: true,
            name: "DingTalk New",
          },
          { useJar: false },
        );
        ctx.assert.equal(seed2.status, 200, "social seed 2 expected 200");
        const r2 = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connCreate,
            provider: "dingtalk",
            display_name: "DingTalk Create",
            link_policy: "create_new_only",
            client_id: "dt_cid_2",
            client_secret: "dt_sec_2",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(r2.status, 201, "create dingtalk create_new_only expected 201");

        // Isolate Flow 2 from Flow 1's monaca_session cookie so /oauth2/authorize issues ?interaction=...
        const flow2 = await runSocialBrowserFlow(ctx, connCreate, {
          clientId: client.clientId,
          http: new HttpClient(ctx.baseUrl),
        });
        ctx.assert.equal(flow2.callbackRes.status, 302, "create_new_only callback expected 302");
        const code2 = extractQueryParam(flow2.redirectTo, "code", ctx.baseUrl);
        ctx.assert.ok(code2, "create_new_only callback missing code");
        const tok2 = await exchangeAuthCode(ctx, { code: code2, verifier: flow2.verifier, clientId: flow2.clientId });
        ctx.assert.equal(tok2.claims.email, newEmail, "create_new_only id_token email mismatch");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connConfirm);
        await deleteConnectorSafe(ctx, adminToken, connCreate);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
        await findAndDeleteAccountByEmail(ctx, adminToken, newEmail);
      }
    },
  },

  // =========================================================================
  // F35 — China SMS & Email Presets (R9-01)
  // =========================================================================
  {
    id: "T1-F35-01",
    name: "Aliyun SMS (aliyun_sms) ACS3-HMAC-SHA256 delivery & OTP verification",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138001${String(Math.floor(10000 + Math.random() * 89999))}`;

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
        ctx.assert.equal(patch.status, 200, `PATCH /v1/sms-connector expected 200, got ${patch.status}: ${patch.text}`);
        const patchBody = asRecord(ctx, patch.json, "sms connector");
        ctx.assert.equal(patchBody.secret_set, true, "secret_set must be true");
        ctx.assert.ok(!patch.text.includes("test_aliyun_secret"), "secret must not be echoed");

        const sendRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/verification/sms`,
          { phone, locale: "zh-CN" },
          { useJar: false },
        );
        ctx.assert.equal(sendRes.status, 200, `POST /verification/sms expected 200, got ${sendRes.status}: ${sendRes.text}`);

        const reqs = await pollMockRequests(
          mock,
          { provider: "aliyun_sms", action: "SendSms" },
          (items) => items.length >= 1,
        );
        ctx.assert.ok(reqs.length >= 1, "expected Aliyun SendSms request at mock");
        const rec = reqs[reqs.length - 1]!;
        ctx.assert.equal(rec.meta?.signatureScheme, "ACS3-HMAC-SHA256", "expected ACS3-HMAC-SHA256 signature");
        ctx.assert.equal(rec.meta?.signatureValid, true, "expected valid ACS3 signature");
        const code = rec.meta?.codeExtracted;
        ctx.assert.ok(typeof code === "string" && /^\d{6}$/.test(code), `expected 6-digit OTP, got ${String(code)}`);

        const verifyRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/verification/sms/verify`,
          { phone, code },
          { useJar: false },
        );
        ctx.assert.equal(verifyRes.status, 200, `verify sms expected 200, got ${verifyRes.status}: ${verifyRes.text}`);
        const vBody = asRecord(ctx, verifyRes.json, "verify response");
        ctx.assert.equal(vBody.verified, true, "expected verified: true");
      });
    },
  },

  {
    id: "T1-F35-02",
    name: "Tencent SMS (tencent_sms) TC3-HMAC-SHA256 delivery & OTP verification",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138002${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patch = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "tencent_sms",
            endpoint: mock.baseUrl,
            from_address: "Monaca",
            secret: "AKID_test_key:test_tencent_secret:1400000000:123456",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patch.status, 200, `PATCH /v1/sms-connector expected 200, got ${patch.status}: ${patch.text}`);

        const sendRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/verification/sms`,
          { phone, locale: "zh-CN" },
          { useJar: false },
        );
        ctx.assert.equal(sendRes.status, 200, `POST /verification/sms expected 200, got ${sendRes.status}`);

        const reqs = await pollMockRequests(
          mock,
          { provider: "tencent_sms", action: "SendSms" },
          (items) => items.length >= 1,
        );
        ctx.assert.ok(reqs.length >= 1, "expected Tencent SendSms request at mock");
        const rec = reqs[reqs.length - 1]!;
        ctx.assert.equal(rec.meta?.signatureScheme, "TC3-HMAC-SHA256", "expected TC3-HMAC-SHA256 signature");
        ctx.assert.equal(rec.meta?.signatureValid, true, "expected valid TC3 signature");
        const code = rec.meta?.codeExtracted;
        ctx.assert.ok(typeof code === "string" && /^\d{6}$/.test(code), `expected 6-digit OTP, got ${String(code)}`);

        const verifyRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/verification/sms/verify`,
          { phone, code },
          { useJar: false },
        );
        ctx.assert.equal(verifyRes.status, 200, `verify sms expected 200, got ${verifyRes.status}`);
        ctx.assert.equal(asRecord(ctx, verifyRes.json, "verify").verified, true, "expected verified: true");
      });
    },
  },

  {
    id: "T1-F35-03",
    name: "Aliyun DirectMail (aliyun_dm) signed email delivery",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "alidm");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f35-03");
        clientRowId = client.rowId;

        await withEmailConnectorSnapshot(ctx, adminToken, async () => {
          const patch = await ctx.http.patchJson(
            "/v1/email-connector",
            {
              provider: "aliyun_dm",
              endpoint: mock.baseUrl,
              from_address: "noreply@monaca.test",
              secret: "LTAI_test_key:test_aliyun_secret",
              enabled: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(patch.status, 200, `PATCH /v1/email-connector expected 200, got ${patch.status}: ${patch.text}`);

          const auth = await beginAuthorize(ctx, { clientId: client.clientId });
          const reqCode = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code`,
            { email: acct.email },
          );
          ctx.assert.equal(reqCode.status, 200, `sign-in/code expected 200, got ${reqCode.status}: ${reqCode.text}`);

          const reqs = await pollMockRequests(
            mock,
            { provider: "aliyun_dm", action: "SingleSendMail" },
            (items) => items.length >= 1,
          );
          ctx.assert.ok(reqs.length >= 1, "expected Aliyun DM SingleSendMail request");
          const rec = reqs[reqs.length - 1]!;
          ctx.assert.equal(rec.meta?.signatureValid, true, "expected valid Aliyun DM signature");
          const code = rec.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string" && /^\d{6}$/.test(code), "expected 6-digit email OTP");

          const verifyRes = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code/verify`,
            { email: acct.email, code },
          );
          ctx.assert.equal(verifyRes.status, 200, `sign-in/code/verify expected 200, got ${verifyRes.status}`);
          const vBody = asRecord(ctx, verifyRes.json, "code verify");
          const authCode = extractQueryParam(String(vBody.redirect_to ?? ""), "code", ctx.baseUrl);
          ctx.assert.ok(authCode, "missing code in redirect_to");
          const tok = await exchangeAuthCode(ctx, { code: authCode, verifier: auth.verifier, clientId: client.clientId });
          ctx.assert.equal(tok.claims.email, acct.email, "email mismatch");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F35-04",
    name: "Tencent SES (tencent_ses) TC3-HMAC-SHA256 signed email delivery",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "tcses");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f35-04");
        clientRowId = client.rowId;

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
          ctx.assert.equal(patch.status, 200, `PATCH /v1/email-connector expected 200, got ${patch.status}: ${patch.text}`);

          const auth = await beginAuthorize(ctx, { clientId: client.clientId });
          const reqCode = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code`,
            { email: acct.email },
          );
          ctx.assert.equal(reqCode.status, 200, `sign-in/code expected 200, got ${reqCode.status}`);

          const reqs = await pollMockRequests(
            mock,
            { provider: "tencent_ses", action: "SendEmail" },
            (items) => items.length >= 1,
          );
          ctx.assert.ok(reqs.length >= 1, "expected Tencent SES SendEmail request");
          const rec = reqs[reqs.length - 1]!;
          ctx.assert.equal(rec.meta?.signatureScheme, "TC3-HMAC-SHA256", "expected TC3-HMAC-SHA256");
          ctx.assert.equal(rec.meta?.signatureValid, true, "expected valid TC3 signature");
          const code = rec.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string" && /^\d{6}$/.test(code), "expected 6-digit email OTP");

          const verifyRes = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/code/verify`,
            { email: acct.email, code },
          );
          ctx.assert.equal(verifyRes.status, 200, "code verify expected 200");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F35-05",
    name: "China connector secret redaction, toggle & audit trail",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const secret = "LTAI_test_key:test_aliyun_secret";
        const p1 = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "aliyun_sms",
            endpoint: mock.baseUrl,
            from_address: "Monaca",
            secret,
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(p1.status, 200, "PATCH sms-connector expected 200");

        const g1 = await ctx.http.get("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(g1.status, 200, "GET sms-connector expected 200");
        const b1 = asRecord(ctx, g1.json, "sms connector get");
        ctx.assert.equal(b1.configured, true, "expected configured: true");
        ctx.assert.equal(b1.secret_set, true, "expected secret_set: true");
        ctx.assert.ok(!g1.text.includes("test_aliyun_secret"), "GET must not leak secret");

        const p2 = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "aliyun_sms",
            endpoint: mock.baseUrl,
            from_address: "Monaca",
            enabled: false,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(p2.status, 200, "toggle enabled:false expected 200");
        ctx.assert.equal(asRecord(ctx, p2.json, "toggled").enabled, false, "expected enabled: false");

        const del = await ctx.http.delete("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(del.status, 204, "DELETE sms-connector expected 204");

        const g2 = await ctx.http.get("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(asRecord(ctx, g2.json, "after delete").configured, false, "expected configured: false");

        const auditRes = await ctx.http.get("/v1/audit?action_prefix=sms_connector.&limit=20", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(auditRes.status, 200, "GET /v1/audit expected 200");
        ctx.assert.ok(!auditRes.text.includes("test_aliyun_secret"), "audit must not leak secret");
        const items = asArray(ctx, asRecord(ctx, auditRes.json, "audit").items, "audit items");
        const actions = items.map((x) => (x as { action?: string }).action);
        ctx.assert.includesItem(actions, "sms_connector.updated", "missing sms_connector.updated audit");
        ctx.assert.includesItem(actions, "sms_connector.deleted", "missing sms_connector.deleted audit");
      });
    },
  },

  // =========================================================================
  // F36 — Phone Identifier Login (R2-02, ADR-Gated)
  // =========================================================================
  {
    id: "T1-F36-01",
    name: "Phone sign-up via SMS OTP creates a phone-first account",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139001${String(Math.floor(10000 + Math.random() * 89999))}`;
      let createdAccountId: string | undefined;
      let createdEmail: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f36-01", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          // A brand-new account is not a member of the org, and `@demo.localhost` is not a
          // registered domain, so the flow needs a pending invitation naming the address it is
          // about to create (contract §6.2). The invitation is what admits it.
          const accountEmail = ctx.fixtures.prefix("phone") + "@demo.localhost";
          const invite = await ctx.http.postJson(
            `/v1/orgs/${encodeURIComponent(ctx.org)}/invitations`,
            { email: accountEmail, role: "member" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.ok(
            invite.status === 201 || invite.status === 200,
            `invitation expected 2xx, got ${invite.status}: ${invite.text}`,
          );

          const auth = await beginAuthorize(ctx, { clientId: client.clientId, scope: "openid profile email phone" });
          const su = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone`,
            { phone },
          );
          ctx.assert.equal(su.status, 200, `phone sign-in request expected 200, got ${su.status}: ${su.text}`);

          const reqs = await pollMockRequests(
            mock,
            { provider: "aliyun_sms", action: "SendSms" },
            (items) => items.length >= 1,
          );
          const code = reqs[reqs.length - 1]?.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string", "missing phone sign-in OTP");

          // The number is unknown, and `phone` is a sign-up identifier, so redeeming the code
          // creates the account (ADR-0005 §5). A real address is supplied so the new account is
          // reachable by the invitation just created; a phone-only account would carry the
          // unroutable placeholder and be refused membership.
          const verify = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone/verify`,
            { phone, code, email: accountEmail },
          );
          ctx.assert.equal(verify.status, 200, `phone sign-up verify expected 200, got ${verify.status}: ${verify.text}`);
          const redirectTo = String(asRecord(ctx, verify.json, "phone verify").redirect_to ?? "");
          const authCode = extractQueryParam(redirectTo, "code", ctx.baseUrl);
          ctx.assert.ok(authCode, "missing auth code after phone sign-up");

          const tok = await exchangeAuthCode(ctx, { code: authCode, verifier: auth.verifier, clientId: client.clientId });
          createdAccountId = typeof tok.claims.sub === "string" ? tok.claims.sub : undefined;
          createdEmail = typeof tok.claims.email === "string" ? tok.claims.email : undefined;
          ctx.assert.equal(tok.claims.phone_number, phone, "id_token missing phone_number");
          ctx.assert.equal(tok.claims.phone_number_verified, true, "phone_number must be verified");
          ctx.assert.equal(
            tok.claims.email_verified,
            false,
            "a phone proof must not mark the supplied email as verified",
          );
          ctx.assert.equal(createdEmail, accountEmail, "the supplied address must address the account");
          const userinfo = await ctx.http.bearerGet(
            `/t/${ctx.tenant}/oauth2/userinfo`,
            tok.accessToken,
            { useJar: false },
          );
          ctx.assert.equal(userinfo.status, 200, `userinfo expected 200, got ${userinfo.status}`);
          ctx.assert.equal(
            asRecord(ctx, userinfo.json, "userinfo").phone_number,
            phone,
            "userinfo phone_number mismatch",
          );
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountByIdLookup(ctx, adminToken, createdAccountId, createdEmail);
      }
    },
  },

  {
    id: "T1-F36-02",
    name: "Phone SMS OTP passwordless sign-in and the phone_number OIDC claim",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139002${String(Math.floor(10000 + Math.random() * 89999))}`;
      const acct = await createAccount(ctx, adminToken, "phone-login");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f36-02", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          // The account holder binds the number from the account centre; there is no admin-side
          // phone binding, because a number's controller is not the admin's (ADR-0005 §5).
          const bindAuth = await passwordSignIn(ctx, acct.email, acct.password, {
            clientId: client.clientId,
          });
          ctx.assert.ok(bindAuth.accessToken, "bind sign-in produced no access token");

          const bindRequest = await ctx.http.postJson(
            `/t/${ctx.tenant}/verification/sms`,
            { phone },
            { useJar: false },
          );
          ctx.assert.equal(
            bindRequest.status,
            200,
            `POST /verification/sms expected 200, got ${bindRequest.status}: ${bindRequest.text}`,
          );
          const bindReqs = await pollMockRequests(
            mock,
            { provider: "aliyun_sms", action: "SendSms" },
            (items) => items.length >= 1,
          );
          const bindCode = bindReqs[bindReqs.length - 1]?.meta?.codeExtracted;
          ctx.assert.ok(typeof bindCode === "string", "missing bind OTP");

          const bound = await ctx.http.postJson(
            `/t/${ctx.tenant}/account/phone/verify`,
            { phone, code: bindCode },
          );
          ctx.assert.equal(bound.status, 200, `bind phone expected 200, got ${bound.status}: ${bound.text}`);

          // A fresh sign-in by the bound number now reaches the same account.
          ctx.http.jar.clear();
          const auth = await beginAuthorize(ctx, { clientId: client.clientId, scope: "openid profile email phone" });
          const reqOtp = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone`,
            { phone },
          );
          ctx.assert.equal(reqOtp.status, 200, `phone code request expected 200, got ${reqOtp.status}: ${reqOtp.text}`);

          const reqs = await pollMockRequests(
            mock,
            { provider: "aliyun_sms", action: "SendSms" },
            (items) => items.length >= 2,
          );
          const code = reqs[reqs.length - 1]?.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string", "missing phone login OTP");

          const ver = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone/verify`,
            { phone, code },
          );
          ctx.assert.equal(ver.status, 200, `phone code verify expected 200, got ${ver.status}: ${ver.text}`);
          const authCode = extractQueryParam(String(asRecord(ctx, ver.json, "verify").redirect_to ?? ""), "code", ctx.baseUrl);
          ctx.assert.ok(authCode, "missing auth code");

          const tok = await exchangeAuthCode(ctx, { code: authCode, verifier: auth.verifier, clientId: client.clientId });
          ctx.assert.equal(tok.claims.sub, acct.accountId, "phone sign-in must reach the bound account");
          ctx.assert.equal(tok.claims.phone_number, phone, "id_token phone_number mismatch");
          ctx.assert.equal(tok.claims.phone_number_verified, true, "id_token phone_number_verified mismatch");

          const ui = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tok.accessToken, { useJar: false });
          ctx.assert.equal(ui.status, 200, "userinfo expected 200");
          ctx.assert.equal(asRecord(ctx, ui.json, "userinfo").phone_number, phone, "userinfo phone_number mismatch");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F36-03",
    name: "Phone identifier does not become an email: password reset stays email-addressed",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 1,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139003${String(Math.floor(10000 + Math.random() * 89999))}`;
      const acct = await createAccount(ctx, adminToken, "phone-reset");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f36-03");
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          const auth = await beginAuthorize(ctx, { clientId: client.clientId });
          // ADR-0005 §7: the admin and recovery surfaces stay email-addressed. A phone number
          // typed into the reset form must be refused as a malformed address, not silently
          // accepted and then used to reset somebody's password.
          const forgot = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/password/forgot`,
            { phone },
          );
          // The reset body has no phone field at all, so the request cannot even be formed.
          ctx.assert.equal(
            forgot.status,
            422,
            `a phone has no place in the reset form, got ${forgot.status}: ${forgot.text}`,
          );

          // The email path still works for the same account.
          const okForgot = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/password/forgot`,
            { email: acct.email },
          );
          ctx.assert.equal(
            okForgot.status,
            200,
            `email password/forgot expected 200, got ${okForgot.status}: ${okForgot.text}`,
          );
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F36-04",
    name: "Account centre phone bind, and the number cannot be stolen by another account",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139004${String(Math.floor(10000 + Math.random() * 89999))}`;
      const acct = await createAccount(ctx, adminToken, "phone-bind");
      const other = await createAccount(ctx, adminToken, "phone-bind-other");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f36-04", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
          const bindReq = await ctx.http.postJson(
            `/t/${ctx.tenant}/verification/sms`,
            { phone },
            { useJar: false },
          );
          ctx.assert.equal(bindReq.status, 200, `POST /verification/sms expected 200, got ${bindReq.status}: ${bindReq.text}`);

          const reqs = await pollMockRequests(
            mock,
            { provider: "aliyun_sms", action: "SendSms" },
            (items) => items.length >= 1,
          );
          const code = reqs[reqs.length - 1]?.meta?.codeExtracted;
          ctx.assert.ok(typeof code === "string", "missing bind OTP");

          const bindVer = await ctx.http.postJson(
            `/t/${ctx.tenant}/account/phone/verify`,
            { phone, code },
          );
          ctx.assert.equal(bindVer.status, 200, `POST /account/phone/verify expected 200, got ${bindVer.status}: ${bindVer.text}`);

          // Another signed-in account cannot claim the same number (ADR-0005 §5). The jar still
          // holds the first account's session, so clear it before signing in as the second —
          // otherwise authorize reuses the live session and never opens an interaction.
          ctx.http.jar.clear();
          const otherSignIn = await passwordSignIn(ctx, other.email, other.password, {
            clientId: client.clientId,
          });
          ctx.assert.ok(otherSignIn.accessToken, "second account sign-in produced no token");
          // `/verification/sms` enforces a per-number cooldown, so the second account cannot ask
          // for a second code for the same number yet. It does not need one: the conflict is
          // decided before the code is redeemed, which is the property being tested.
          const stolen = await ctx.http.postJson(
            `/t/${ctx.tenant}/account/phone/verify`,
            { phone, code: "000000" },
          );
          ctx.assert.problem(stolen, 409, "MONACA_PHONE_TAKEN");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
        await deleteAccountSafe(ctx, adminToken, other.accountId, other.email);
      }
    },
  },

  {
    id: "T1-F36-05",
    name: "Discovery and sign-in-experience agree on the phone policy",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const before = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
      const snapshot = asRecord(ctx, before.json, "sign-in-experience");

      const claimsOf = async (): Promise<{ claims: string[]; scopes: string[] }> => {
        const res = await ctx.http.get(`/t/${ctx.tenant}/.well-known/openid-configuration`, {
          useJar: false,
        });
        ctx.assert.equal(res.status, 200, `discovery expected 200, got ${res.status}`);
        const disc = asRecord(ctx, res.json, "openid-configuration");
        return {
          claims: asArray(ctx, disc.claims_supported, "claims_supported").map(String),
          scopes: asArray(ctx, disc.scopes_supported, "scopes_supported").map(String),
        };
      };

      try {
        // Off: the tenant cannot produce a phone claim, so discovery must not advertise one.
        await ctx.http.patchJson(
          "/v1/sign-in-experience",
          { phone_sign_in_enabled: false },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        const off = await claimsOf();
        ctx.assert.ok(!off.claims.includes("phone_number"), "phone off: claims must omit phone_number");
        ctx.assert.ok(!off.scopes.includes("phone"), "phone off: scopes must omit phone");

        // On: both the claim and the scope appear.
        await ctx.http.patchJson(
          "/v1/sign-in-experience",
          { phone_sign_in_enabled: true },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        const on = await claimsOf();
        ctx.assert.includesItem(on.claims, "phone_number", "phone on: claims missing phone_number");
        ctx.assert.includesItem(
          on.claims,
          "phone_number_verified",
          "phone on: claims missing phone_number_verified",
        );
        ctx.assert.includesItem(on.scopes, "phone", "phone on: scopes missing phone");

        const sieRes = await ctx.http.get(`/t/${ctx.tenant}/sign-in-experience`, { useJar: false });
        ctx.assert.equal(sieRes.status, 200, "sign-in-experience expected 200");
        ctx.assert.equal(
          asRecord(ctx, sieRes.json, "sign-in-experience").phone_sign_in_enabled,
          true,
          "sign-in-experience must report phone_sign_in_enabled",
        );
      } finally {
        await ctx.http.patchJson(
          "/v1/sign-in-experience",
          {
            phone_sign_in_enabled: snapshot.phone_sign_in_enabled ?? false,
            sign_up_identifiers: snapshot.sign_up_identifiers,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
      }
    },
  },

  // =========================================================================
  // F37 — User Groups (R3-03)
  // =========================================================================
  {
    id: "T1-F37-01",
    name: "Group CRUD lifecycle (POST/GET/PATCH/DELETE /v1/groups)",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const name = ctx.fixtures.prefix("grp");
      const renamed = `${name}-v2`;
      let groupId: string | undefined;

      try {
        const createRes = await ctx.http.postJson(
          "/v1/groups",
          { name, description: "Engineering" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createRes.status, 201, `POST /v1/groups expected 201, got ${createRes.status}: ${createRes.text}`);
        const created = asRecord(ctx, createRes.json, "created group");
        groupId = String(created.id ?? "");
        ctx.assert.ok(groupId.startsWith("grp_"), `expected grp_ id, got ${groupId}`);
        ctx.assert.equal(created.name, name, "group name mismatch");

        const listRes = await ctx.http.get("/v1/groups", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(listRes.status, 200, "GET /v1/groups expected 200");
        const items = asArray(ctx, asRecord(ctx, listRes.json, "groups list").items, "groups items");
        ctx.assert.ok(
          items.some((g) => (g as { id?: string }).id === groupId),
          "GET /v1/groups missing created group",
        );

        const patchRes = await ctx.http.patchJson(
          `/v1/groups/${encodeURIComponent(groupId)}`,
          { name: renamed, description: "Platform Eng" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patchRes.status, 200, `PATCH /v1/groups/{id} expected 200, got ${patchRes.status}`);
        ctx.assert.equal(asRecord(ctx, patchRes.json, "patched group").name, renamed, "patched name mismatch");

        const delRes = await ctx.http.delete(`/v1/groups/${encodeURIComponent(groupId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(delRes.status, 204, `DELETE /v1/groups/{id} expected 204, got ${delRes.status}`);

        const afterGet = await ctx.http.get(`/v1/groups/${encodeURIComponent(groupId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(afterGet.status, 404, "GET deleted group expected 404");
        groupId = undefined;
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
      }
    },
  },

  {
    id: "T1-F37-02",
    name: "Group membership add/list/remove (group_members)",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grp-mem");
      let groupId: string | undefined;

      try {
        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("gmem"), description: "Members test" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, "create group expected 201");
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const addRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: acct.accountId },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(addRes.status === 201 || addRes.status === 204, `add member expected 201/204, got ${addRes.status}`);

        const listRes = await ctx.http.get(`/v1/groups/${encodeURIComponent(groupId)}/members`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(listRes.status, 200, "list members expected 200");
        const members = asArray(ctx, asRecord(ctx, listRes.json, "members").items, "members items");
        ctx.assert.ok(
          members.some((m) => (m as { account_id?: string; id?: string }).account_id === acct.accountId || (m as { id?: string }).id === acct.accountId),
          "added member missing from group list",
        );

        const rmRes = await ctx.http.delete(
          `/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(acct.accountId)}`,
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rmRes.status, 204, `remove member expected 204, got ${rmRes.status}`);

        const listAfter = await ctx.http.get(`/v1/groups/${encodeURIComponent(groupId)}/members`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        const afterItems = asArray(ctx, asRecord(ctx, listAfter.json, "members after").items, "items");
        ctx.assert.ok(
          afterItems.every((m) => (m as { account_id?: string; id?: string }).account_id !== acct.accountId && (m as { id?: string }).id !== acct.accountId),
          "removed member still present",
        );
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F37-03",
    name: "Group role binding & effective role inheritance in id_token",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const roleName = ctx.fixtures.prefix("reng");
      const scopeName = "reports:read";
      const acct = await createAccount(ctx, adminToken, "grp-inh");
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createScopeClient(ctx, adminToken, "gscope", ["openid", "profile", "email", scopeName]);
        clientRowId = client.rowId;

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Reports reader", permissions: [scopeName] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, "create role expected 201");
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("geng"), description: "Eng group" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, "create group expected 201");
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 204 || bindRes.status === 201, `bind group role expected 204/201, got ${bindRes.status}`);

        const addRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: acct.accountId },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(addRes.status === 204 || addRes.status === 201, "add member expected 204/201");

        const tok = await passwordSignIn(ctx, acct.email, acct.password, {
          clientId: client.clientId,
          scope: `openid ${scopeName}`,
        });
        const roles = asArray(ctx, tok.claims.roles, "id_token.roles").map(String);
        ctx.assert.includesItem(roles, roleName, "id_token.roles missing inherited group role");
        const accessClaims = decodeJwtPayload(ctx, tok.accessToken, "access_token");
        const grantedScopes = asArray(ctx, accessClaims.scope, "access_token.scope").map(String);
        ctx.assert.includesItem(grantedScopes, scopeName, "access_token.scope missing inherited permission");
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
        await deleteRoleSafe(ctx, adminToken, roleId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F37-04",
    name: "Immediate loss of inherited permissions on member removal or role unbind",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const roleName = ctx.fixtures.prefix("rloss");
      const scopeName = "reports:write";
      const acct = await createAccount(ctx, adminToken, "grp-loss");
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createScopeClient(ctx, adminToken, "gloss", ["openid", scopeName]);
        clientRowId = client.rowId;

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Loss test", permissions: [scopeName] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, `create role expected 201, got ${rRes.status}`);
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("gl"), description: "Loss group" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `create group expected 201, got ${gRes.status}`);
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const bindRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/${encodeURIComponent(roleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204, `bind group role expected 201/204, got ${bindRes.status}`);
        const addRes = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: acct.accountId },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(addRes.status === 201 || addRes.status === 204, `add group member expected 201/204, got ${addRes.status}`);

        // Verify initially authorized
        await passwordSignIn(ctx, acct.email, acct.password, {
          clientId: client.clientId,
          scope: `openid ${scopeName}`,
        });

        // Remove member
        const rm = await ctx.http.delete(
          `/v1/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(acct.accountId)}`,
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rm.status, 204, "member removal expected 204");

        // Fresh authorize + sign-in must be refused (clear CookieJar after prior passwordSignIn)
        ctx.http.jar.clear();
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId, scope: `openid ${scopeName}` });
        const denied = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/sign-in`,
          { identifier: acct.email, password: acct.password },
          { useJar: false },
        );
        ctx.assert.problem(denied, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
        await deleteRoleSafe(ctx, adminToken, roleId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F37-05",
    name: "Union of direct + multi-group inherited roles & audit events",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const r1Name = ctx.fixtures.prefix("r1");
      const r2Name = ctx.fixtures.prefix("r2");
      const r3Name = ctx.fixtures.prefix("r3");
      const acct = await createAccount(ctx, adminToken, "grp-union");
      let r1Id: string | undefined;
      let r2Id: string | undefined;
      let r3Id: string | undefined;
      let g1Id: string | undefined;
      let g2Id: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f37-05");
        clientRowId = client.rowId;

        const mkRole = async (name: string) => {
          const r = await ctx.http.postJson(
            "/v1/roles",
            { name, description: name, permissions: [] },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(r.status, 201, `create role ${name} expected 201`);
          return String(asRecord(ctx, r.json, name).id ?? "");
        };
        const mkGroup = async (label: string) => {
          const g = await ctx.http.postJson(
            "/v1/groups",
            { name: ctx.fixtures.prefix(label), description: label },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(g.status, 201, `create group ${label} expected 201`);
          return String(asRecord(ctx, g.json, label).id ?? "");
        };

        r1Id = await mkRole(r1Name);
        r2Id = await mkRole(r2Name);
        r3Id = await mkRole(r3Name);
        g1Id = await mkGroup("g1");
        g2Id = await mkGroup("g2");

        const ar1 = await ctx.http.postJson(`/v1/accounts/${acct.accountId}/roles/${r1Id}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(ar1.status === 201 || ar1.status === 204, `assign account role expected 201/204, got ${ar1.status}`);
        const gr2 = await ctx.http.postJson(`/v1/groups/${g1Id}/roles/${r2Id}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(gr2.status === 201 || gr2.status === 204, `bind g1 role expected 201/204, got ${gr2.status}`);
        const gr3 = await ctx.http.postJson(`/v1/groups/${g2Id}/roles/${r3Id}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(gr3.status === 201 || gr3.status === 204, `bind g2 role expected 201/204, got ${gr3.status}`);
        // Also assign r1 via g2 to verify deduplication
        const gr1 = await ctx.http.postJson(`/v1/groups/${g2Id}/roles/${r1Id}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(gr1.status === 201 || gr1.status === 204, `bind g2 r1 expected 201/204, got ${gr1.status}`);

        const gm1 = await ctx.http.postJson(`/v1/groups/${g1Id}/members`, { account_id: acct.accountId }, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(gm1.status === 201 || gm1.status === 204, `add g1 member expected 201/204, got ${gm1.status}`);
        const gm2 = await ctx.http.postJson(`/v1/groups/${g2Id}/members`, { account_id: acct.accountId }, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(gm2.status === 201 || gm2.status === 204, `add g2 member expected 201/204, got ${gm2.status}`);

        const tok = await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const roles = asArray(ctx, tok.claims.roles, "id_token.roles").map(String);
        ctx.assert.includesItem(roles, r1Name, "missing direct role r1");
        ctx.assert.includesItem(roles, r2Name, "missing g1 role r2");
        ctx.assert.includesItem(roles, r3Name, "missing g2 role r3");
        ctx.assert.equal(new Set(roles).size, roles.length, "id_token.roles must be deduplicated");

        const auditRes = await ctx.http.get("/v1/audit?action_prefix=group.&limit=20", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(auditRes.status, 200, "GET /v1/audit expected 200");
        const actions = asArray(ctx, asRecord(ctx, auditRes.json, "audit").items, "audit items").map(
          (i) => (i as { action?: string }).action,
        );
        ctx.assert.includesItem(actions, "group.created", "missing group.created audit");
        ctx.assert.includesItem(actions, "group.member_added", "missing group.member_added audit");
        ctx.assert.includesItem(actions, "group.role_assigned", "missing group.role_assigned audit");
      } finally {
        await deleteGroupSafe(ctx, adminToken, g1Id);
        await deleteGroupSafe(ctx, adminToken, g2Id);
        await deleteRoleSafe(ctx, adminToken, r1Id);
        await deleteRoleSafe(ctx, adminToken, r2Id);
        await deleteRoleSafe(ctx, adminToken, r3Id);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  // =========================================================================
  // F38 — Custom User Attributes (R3-04)
  // =========================================================================
  {
    id: "T1-F38-01",
    name: "Custom attribute schema definition CRUD",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const deptKey = ctx.fixtures.username("dept");
      const tierKey = ctx.fixtures.username("tier");

      await withCustomAttributeSnapshot(ctx, adminToken, [deptKey, tierKey], async () => {
        const c1 = await ctx.http.postJson(
          "/v1/custom-attributes",
          {
            key: deptKey,
            type: "string",
            oidc_claim: true,
            user_writable: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(c1.status, 201, `POST /v1/custom-attributes expected 201, got ${c1.status}: ${c1.text}`);

        const c2 = await ctx.http.postJson(
          "/v1/custom-attributes",
          {
            key: tierKey,
            type: "enum",
            enum_values: ["free", "pro"],
            oidc_claim: false,
            user_writable: false,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(c2.status, 201, `POST enum custom attribute expected 201, got ${c2.status}`);

        const list = await ctx.http.get("/v1/custom-attributes", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(list.status, 200, "GET /v1/custom-attributes expected 200");
        const items = asArray(ctx, asRecord(ctx, list.json, "schema list").items, "items");
        ctx.assert.ok(items.some((x) => (x as { key?: string }).key === deptKey), "missing deptKey in schema");
        ctx.assert.ok(items.some((x) => (x as { key?: string }).key === tierKey), "missing tierKey in schema");

        const del = await ctx.http.delete(`/v1/custom-attributes/${encodeURIComponent(tierKey)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(del.status, 204, "DELETE custom attribute expected 204");
      });
    },
  },

  {
    id: "T1-F38-02",
    name: "Create & update account with valid custom_attributes",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const deptKey = ctx.fixtures.username("dept");
      const empKey = ctx.fixtures.username("emp");
      let accountId: string | undefined;
      let email: string | undefined;

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [deptKey, empKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: deptKey, type: "string", user_writable: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);
          const ca2 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: empKey, type: "string", pattern: "^E\\d{4}$", user_writable: false },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca2.status, 201, `POST /v1/custom-attributes expected 201, got ${ca2.status}`);

          const acct = await createAccount(ctx, adminToken, "attr-acc", {
            joinOrg: false,
            customAttributes: { [deptKey]: "platform", [empKey]: "E0042" },
          });
          accountId = acct.accountId;
          email = acct.email;

          const getRes = await ctx.http.get(`/v1/accounts/${encodeURIComponent(accountId)}`, {
            useJar: false,
            headers: adminHeaders(adminToken),
          });
          ctx.assert.equal(getRes.status, 200, "GET account expected 200");
          const attrs = asRecord(ctx, asRecord(ctx, getRes.json, "account").custom_attributes, "custom_attributes");
          ctx.assert.equal(attrs[deptKey], "platform", "deptKey mismatch");
          ctx.assert.equal(attrs[empKey], "E0042", "empKey mismatch");
        });
      } finally {
        await deleteAccountSafe(ctx, adminToken, accountId, email);
      }
    },
  },

  {
    id: "T1-F38-03",
    name: "Self-service profile read/update of user-editable custom attributes",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const bioKey = ctx.fixtures.username("bio");
      const acct = await createAccount(ctx, adminToken, "attr-self");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f38-03");
        clientRowId = client.rowId;

        await withCustomAttributeSnapshot(ctx, adminToken, [bioKey], async () => {
          const defRes = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: bioKey, type: "string", max_length: 120, user_writable: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(defRes.status, 201, "create user_writable attribute expected 201");

          await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
          const patchRes = await ctx.http.patchJson(`/t/${ctx.tenant}/account`, {
            custom_attributes: { [bioKey]: "Building unified IAM" },
          });
          ctx.assert.equal(patchRes.status, 200, `PATCH /t/account expected 200, got ${patchRes.status}: ${patchRes.text}`);

          const profRes = await ctx.http.get(`/t/${ctx.tenant}/account`);
          ctx.assert.equal(profRes.status, 200, "GET /t/account expected 200");
          const attrs = asRecord(ctx, asRecord(ctx, profRes.json, "profile").custom_attributes, "custom_attributes");
          ctx.assert.equal(attrs[bioKey], "Building unified IAM", "self-service custom attribute mismatch");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F38-04",
    name: "OIDC id_token & /oauth2/userinfo claim projection",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const projKey = ctx.fixtures.username("dept");
      const hiddenKey = ctx.fixtures.username("secret_note");
      let accountId: string | undefined;
      let email: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f38-04");
        clientRowId = client.rowId;

        await withCustomAttributeSnapshot(ctx, adminToken, [projKey, hiddenKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: projKey, type: "string", oidc_claim: true },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);
          const ca2 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: hiddenKey, type: "string", oidc_claim: false },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca2.status, 201, `POST /v1/custom-attributes expected 201, got ${ca2.status}`);

          const acct = await createAccount(ctx, adminToken, "attr-oidc", {
            customAttributes: { [projKey]: "security", [hiddenKey]: "internal-only" },
          });
          accountId = acct.accountId;
          email = acct.email;

          const tok = await passwordSignIn(ctx, acct.email, acct.password, {
            clientId: client.clientId,
            scope: "openid profile email",
          });
          ctx.assert.equal(tok.claims[projKey], "security", "id_token missing projected custom attribute");
          ctx.assert.equal(tok.claims[hiddenKey], undefined, "id_token leaked non-projected attribute");

          const uiRes = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tok.accessToken, { useJar: false });
          ctx.assert.equal(uiRes.status, 200, "userinfo expected 200");
          const ui = asRecord(ctx, uiRes.json, "userinfo");
          ctx.assert.equal(ui[projKey], "security", "userinfo missing projected custom attribute");
          ctx.assert.equal(ui[hiddenKey], undefined, "userinfo leaked non-projected attribute");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, accountId, email);
      }
    },
  },

  {
    id: "T1-F38-05",
    name: "Optional / partial update preserves unspecified custom attributes",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const deptKey = ctx.fixtures.username("dept");
      const empKey = ctx.fixtures.username("emp");
      let accountId: string | undefined;
      let email: string | undefined;

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [deptKey, empKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: deptKey, type: "string" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);
          const ca2 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: empKey, type: "string" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca2.status, 201, `POST /v1/custom-attributes expected 201, got ${ca2.status}`);

          const acct = await createAccount(ctx, adminToken, "attr-partial", {
            joinOrg: false,
            customAttributes: { [deptKey]: "platform", [empKey]: "E0001" },
          });
          accountId = acct.accountId;
          email = acct.email;

          const p1 = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(accountId)}`,
            { custom_attributes: { [empKey]: "E0099" } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(p1.status, 200, "partial update expected 200");
          const attrs1 = asRecord(ctx, asRecord(ctx, p1.json, "account").custom_attributes, "attrs1");
          ctx.assert.equal(attrs1[deptKey], "platform", "unspecified attribute must be preserved");
          ctx.assert.equal(attrs1[empKey], "E0099", "updated attribute mismatch");

          const p2 = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(accountId)}`,
            { custom_attributes: { [empKey]: null } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(p2.status, 200, "null clear expected 200");
          const attrs2 = asRecord(ctx, asRecord(ctx, p2.json, "account").custom_attributes, "attrs2");
          ctx.assert.equal(attrs2[deptKey], "platform", "deptKey must still exist");
          ctx.assert.equal(attrs2[empKey], undefined, "cleared attribute must be removed");
        });
      } finally {
        await deleteAccountSafe(ctx, adminToken, accountId, email);
      }
    },
  },

  // =========================================================================
  // F39 — Bulk User Import / Export (R3-05)
  // =========================================================================
  {
    id: "T1-F39-01",
    name: "Bulk import dry_run=true validates without persisting",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const tag = ctx.fixtures.prefix("dry");
      const users = [1, 2, 3].map((i) => ({
        email: `${tag}-${i}@e2e.test`,
        display_name: `Dry User ${i}`,
        password: STRONG_PASSWORD,
      }));

      const res = await ctx.http.postJson(
        "/v1/accounts/import",
        { dry_run: true, format: "json", users },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.equal(res.status, 200, `bulk import dry_run expected 200, got ${res.status}: ${res.text}`);
      const body = asRecord(ctx, res.json, "dry_run result");
      ctx.assert.equal(body.dry_run, true, "expected dry_run: true");
      ctx.assert.equal(body.valid, 3, "expected valid: 3");
      ctx.assert.equal(body.invalid, 0, "expected invalid: 0");
      ctx.assert.equal(body.created, 0, "expected created: 0");

      const search = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(tag)}`, {
        useJar: false,
        headers: adminHeaders(adminToken),
      });
      ctx.assert.equal(search.status, 200, "GET /v1/accounts expected 200");
      const items = asArray(ctx, asRecord(ctx, search.json, "accounts").items, "items");
      ctx.assert.equal(items.length, 0, "dry_run must not persist accounts");
    },
  },

  {
    id: "T1-F39-02",
    name: "Bulk JSON user import & idempotency (on_conflict=skip)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const emails = [1, 2, 3].map((i) => ctx.fixtures.email(`bulkj-${i}`));
      const users = emails.map((email, idx) => ({
        email,
        display_name: `Bulk JSON ${idx + 1}`,
        password: STRONG_PASSWORD,
      }));
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f39-02");
        clientRowId = client.rowId;

        const res = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: false, format: "json", users },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(res.status === 200 || res.status === 201, `bulk import expected 200/201, got ${res.status}: ${res.text}`);
        const body = asRecord(ctx, res.json, "import result");
        ctx.assert.equal(body.created, 3, "expected created: 3");
        const errors = Array.isArray(body.errors) ? body.errors : [];
        ctx.assert.equal(errors.length, 0, "expected 0 import errors");

        // Verify imported user can sign in
        const tok = await passwordSignIn(ctx, emails[0]!, STRONG_PASSWORD, { clientId: client.clientId });
        ctx.assert.equal(tok.claims.email, emails[0], "imported user sign-in email mismatch");

        // Re-import with on_conflict: "skip"
        const res2 = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: false, format: "json", on_conflict: "skip", users },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(res2.status, 200, "idempotent re-import expected 200");
        const b2 = asRecord(ctx, res2.json, "re-import result");
        ctx.assert.equal(b2.created, 0, "expected created: 0 on re-import");
        ctx.assert.equal(b2.skipped, 3, "expected skipped: 3 on re-import");
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        for (const e of emails) {
          await findAndDeleteAccountByEmail(ctx, adminToken, e);
        }
      }
    },
  },

  {
    id: "T1-F39-03",
    name: "Bulk CSV user import with custom attributes",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const e1 = ctx.fixtures.email("csv-1");
      const e2 = ctx.fixtures.email("csv-2");
      const csv = [
        "email,display_name,state",
        `${e1},"CSV User One",active`,
        `${e2},"CSV User Two",active`,
      ].join("\n");

      try {
        const res = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: false, format: "csv", csv },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(res.status === 200 || res.status === 201, `CSV import expected 200/201, got ${res.status}: ${res.text}`);
        const body = asRecord(ctx, res.json, "csv import");
        ctx.assert.equal(body.created, 2, "expected created: 2 from CSV");

        const list1 = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(e1)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        const items1 = asArray(ctx, asRecord(ctx, list1.json, "list1").items, "items");
        ctx.assert.ok(items1.some((u) => (u as { email?: string }).email === e1), "CSV user 1 missing");

        const auditRes = await ctx.http.get("/v1/audit?action_prefix=account.&limit=20", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(auditRes.status, 200, "GET /v1/audit expected 200");
        const actions = asArray(ctx, asRecord(ctx, auditRes.json, "audit").items, "items").map(
          (i) => (i as { action?: string }).action,
        );
        ctx.assert.ok(
          actions.includes("account.bulk_imported") || actions.includes("accounts.imported"),
          `expected bulk import audit event, got ${JSON.stringify(actions)}`,
        );
      } finally {
        await findAndDeleteAccountByEmail(ctx, adminToken, e1);
        await findAndDeleteAccountByEmail(ctx, adminToken, e2);
      }
    },
  },

  {
    id: "T1-F39-04",
    name: "Bulk user export (JSON & CSV) excludes password hashes & MFA secrets",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "exp-sec");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f39-04");
        clientRowId = client.rowId;

        await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const totp = await ctx.http.postJson(`/t/${ctx.tenant}/account/mfa/totp`, {});
        ctx.assert.equal(totp.status, 200, "TOTP enroll expected 200");

        for (const format of ["json", "csv"] as const) {
          const exp = await ctx.http.get(
            `/v1/accounts/export?format=${format}&query=${encodeURIComponent(acct.email)}`,
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(exp.status, 200, `export ${format} expected 200, got ${exp.status}: ${exp.text}`);
          ctx.assert.includes(exp.text, acct.email, `export ${format} missing target account`);
          ctx.assert.ok(!exp.text.includes("$argon2id$"), `export ${format} leaked argon2 hash`);
          ctx.assert.ok(!exp.text.includes("password_hash"), `export ${format} contains password_hash field`);
          ctx.assert.ok(!exp.text.includes("secret_enc"), `export ${format} contains secret_enc field`);
          ctx.assert.ok(!exp.text.includes("backup_codes"), `export ${format} contains backup_codes`);
          const secret = (totp.json as { secret?: string } | null)?.secret;
          if (secret) {
            ctx.assert.ok(!exp.text.includes(secret), `export ${format} leaked TOTP secret`);
          }
        }
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T1-F39-05",
    name: "Bulk export pagination/filtering & audit event",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const a1 = await createAccount(ctx, adminToken, "exp-filt-active");
      const a2 = await createAccount(ctx, adminToken, "exp-filt-dis");

      try {
        const disRes = await ctx.http.patchJson(
          `/v1/accounts/${encodeURIComponent(a2.accountId)}`,
          { state: "disabled" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(disRes.status, 200, `PATCH account disabled expected 200, got ${disRes.status}`);

        const exp = await ctx.http.get(
          `/v1/accounts/export?format=json&state=active&query=${encodeURIComponent(ctx.fixtures.prefix("exp-filt"))}`,
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(exp.status, 200, "filtered export expected 200");
        ctx.assert.includes(exp.text, a1.email, "filtered export missing active account");
        ctx.assert.ok(!exp.text.includes(a2.email), "filtered export should exclude disabled account");

        const auditRes = await ctx.http.get("/v1/audit?limit=20", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(auditRes.status, 200, "GET /v1/audit expected 200");
        const actions = asArray(ctx, asRecord(ctx, auditRes.json, "audit").items, "items").map(
          (i) => (i as { action?: string }).action,
        );
        ctx.assert.ok(
          actions.includes("accounts.exported") || actions.includes("account.bulk_exported"),
          `expected bulk export audit event, got ${JSON.stringify(actions)}`,
        );
      } finally {
        await deleteAccountSafe(ctx, adminToken, a1.accountId, a1.email);
        await deleteAccountSafe(ctx, adminToken, a2.accountId, a2.email);
      }
    },
  },

  // =========================================================================
  // F40 — SCIM 2.0 (R3-01)
  // =========================================================================
  {
    id: "T1-F40-01",
    name: "SCIM 2.0 discovery (/scim/v2/ServiceProviderConfig, /Schemas, /ResourceTypes)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      for (const path of ["/scim/v2/ServiceProviderConfig", "/scim/v2/Schemas", "/scim/v2/ResourceTypes"]) {
        const res = await ctx.http.get(path, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(res.status, 200, `GET ${path} expected 200, got ${res.status}: ${res.text}`);
        const ct = (res.headers.get("content-type") ?? "").toLowerCase();
        ctx.assert.ok(
          ct.includes("application/scim+json") || ct.includes("application/json"),
          `${path} unexpected content-type ${ct}`,
        );
      }
      const spc = await ctx.http.get("/scim/v2/ServiceProviderConfig", {
        useJar: false,
        headers: adminHeaders(adminToken),
      });
      const schemas = asArray(ctx, asRecord(ctx, spc.json, "SPC").schemas, "SPC.schemas").map(String);
      ctx.assert.includesItem(
        schemas,
        "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig",
        "missing SPC schema URN",
      );
    },
  },

  {
    id: "T1-F40-02",
    name: "SCIM 2.0 Users CRUD (POST, GET, PUT, DELETE /scim/v2/Users)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const email = ctx.fixtures.email("scim-u");
      let userId: string | undefined;

      try {
        const createRes = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            displayName: "SCIM User",
            name: { formatted: "SCIM User" },
            emails: [{ value: email, primary: true, type: "work" }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createRes.status, 201, `POST /scim/v2/Users expected 201, got ${createRes.status}: ${createRes.text}`);
        const created = asRecord(ctx, createRes.json, "SCIM user");
        userId = String(created.id ?? "");
        ctx.assert.ok(userId.length > 0, "SCIM user missing id");
        ctx.assert.equal(asRecord(ctx, created.meta, "meta").resourceType, "User", "meta.resourceType mismatch");

        const getRes = await ctx.http.get(`/scim/v2/Users/${encodeURIComponent(userId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(getRes.status, 200, "GET SCIM user expected 200");

        const putRes = await ctx.http.putJson(
          `/scim/v2/Users/${encodeURIComponent(userId)}`,
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            displayName: "SCIM User Updated",
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(putRes.status, 200, `PUT SCIM user expected 200, got ${putRes.status}`);
        ctx.assert.equal(asRecord(ctx, putRes.json, "PUT user").displayName, "SCIM User Updated", "displayName not updated");

        const delRes = await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(delRes.status, 204, `DELETE SCIM user expected 204, got ${delRes.status}`);

        const afterGet = await ctx.http.get(`/scim/v2/Users/${encodeURIComponent(userId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(afterGet.status, 404, "GET deleted SCIM user expected 404");
        userId = undefined;
      } finally {
        if (userId) {
          await ctx.http
            .delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, {
              useJar: false,
              headers: adminHeaders(adminToken),
            })
            .catch(() => {});
        }
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F40-03",
    name: "SCIM 2.0 Users filter & pagination (eq, sw, startIndex, count)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const e1 = ctx.fixtures.email("scim-f1");
      const e2 = ctx.fixtures.email("scim-f2");
      let id1: string | undefined;
      let id2: string | undefined;

      try {
        const mk = async (email: string) => {
          const r = await ctx.http.postJson(
            "/scim/v2/Users",
            {
              schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
              userName: email,
              emails: [{ value: email, primary: true }],
              active: true,
            },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(r.status, 201, "POST SCIM user expected 201");
          return String(asRecord(ctx, r.json, "user").id ?? "");
        };
        id1 = await mk(e1);
        id2 = await mk(e2);

        const eqRes = await ctx.http.get(
          `/scim/v2/Users?filter=${encodeURIComponent(`userName eq "${e1}"`)}&startIndex=1&count=10`,
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(eqRes.status, 200, "SCIM eq filter expected 200");
        const eqBody = asRecord(ctx, eqRes.json, "ListResponse");
        ctx.assert.equal(eqBody.totalResults, 1, "expected totalResults: 1");
        const eqResources = asArray(ctx, eqBody.Resources, "Resources");
        ctx.assert.equal(eqResources.length, 1, "expected Resources.length === 1");

        const swPrefix = ctx.fixtures.prefix("scim-f");
        const swRes = await ctx.http.get(
          `/scim/v2/Users?filter=${encodeURIComponent(`userName sw "${swPrefix}"`)}&startIndex=1&count=10`,
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(swRes.status, 200, "SCIM sw filter expected 200");
        const swBody = asRecord(ctx, swRes.json, "sw ListResponse");
        ctx.assert.ok(Number(swBody.totalResults) >= 2, "sw filter expected >= 2 matches");
      } finally {
        if (id1) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(id1)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (id2) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(id2)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, e1);
        await findAndDeleteAccountByEmail(ctx, adminToken, e2);
      }
    },
  },

  {
    id: "T1-F40-04",
    name: "SCIM 2.0 PATCH active:false suspends account & revokes live sessions/tokens",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const email = ctx.fixtures.email("scim-suspend");
      let userId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f40-04");
        clientRowId = client.rowId;

        const scimCreate = await ctx.http.postJson(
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
        ctx.assert.equal(scimCreate.status, 201, "POST SCIM user expected 201");
        userId = String(asRecord(ctx, scimCreate.json, "SCIM user").id ?? "");

        const tok = await passwordSignIn(ctx, email, STRONG_PASSWORD, { clientId: client.clientId });
        ctx.assert.ok(tok.refreshToken, "expected refresh_token");

        const patchRes = await ctx.http.patchJson(
          `/scim/v2/Users/${encodeURIComponent(userId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "replace", path: "active", value: false }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patchRes.status, 200, `SCIM PATCH active:false expected 200, got ${patchRes.status}`);
        ctx.assert.equal(asRecord(ctx, patchRes.json, "patched user").active, false, "expected active: false");

        const uiAfter = await ctx.http.bearerGet(`/t/${ctx.tenant}/oauth2/userinfo`, tok.accessToken, { useJar: false });
        ctx.assert.equal(uiAfter.status, 401, "revoked access_token must fail userinfo with 401");

        const refAfter = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "refresh_token",
            refresh_token: tok.refreshToken,
            client_id: client.clientId,
          },
          { useJar: false },
        );
        ctx.assert.tokenError(refAfter, 400, "invalid_grant");

        ctx.http.jar.clear();
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const signInAfter = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/sign-in`,
          { identifier: email, password: STRONG_PASSWORD },
          { useJar: false },
        );
        ctx.assert.equal(signInAfter.status, 401, "suspended user password sign-in must return 401");
      } finally {
        if (userId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F40-05",
    name: "SCIM 2.0 Groups CRUD & member sync (POST/GET/PATCH/DELETE /scim/v2/Groups)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const email = ctx.fixtures.email("scim-gm");
      const groupName = ctx.fixtures.prefix("scim-grp");
      let userId: string | undefined;
      let groupId: string | undefined;

      try {
        const uRes = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(uRes.status, 201, "POST SCIM user expected 201");
        userId = String(asRecord(ctx, uRes.json, "user").id ?? "");

        const gRes = await ctx.http.postJson(
          "/scim/v2/Groups",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            displayName: groupName,
            members: [{ value: userId }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `POST /scim/v2/Groups expected 201, got ${gRes.status}: ${gRes.text}`);
        groupId = String(asRecord(ctx, gRes.json, "SCIM group").id ?? "");

        const getG = await ctx.http.get(`/scim/v2/Groups/${encodeURIComponent(groupId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(getG.status, 200, "GET SCIM group expected 200");
        const members = asArray(ctx, asRecord(ctx, getG.json, "SCIM group").members, "members");
        ctx.assert.ok(members.some((m) => (m as { value?: string }).value === userId), "SCIM group missing member");

        // Verify reflected in /v1/groups
        const v1Groups = await ctx.http.get("/v1/groups", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(v1Groups.status, 200, "GET /v1/groups expected 200");
        const v1Items = asArray(ctx, asRecord(ctx, v1Groups.json, "v1 groups").items, "items");
        ctx.assert.ok(v1Items.some((g) => (g as { name?: string }).name === groupName), "SCIM group not synced to /v1/groups");

        // Remove member via PATCH
        const patchG = await ctx.http.patchJson(
          `/scim/v2/Groups/${encodeURIComponent(groupId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "remove", path: `members[value eq "${userId}"]` }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patchG.status, 200, `PATCH SCIM group remove expected 200, got ${patchG.status}`);

        const delG = await ctx.http.delete(`/scim/v2/Groups/${encodeURIComponent(groupId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(delG.status, 204, "DELETE SCIM group expected 204");
        groupId = undefined;
      } finally {
        if (groupId) await ctx.http.delete(`/scim/v2/Groups/${encodeURIComponent(groupId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        if (userId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  // =========================================================================
  // F41 — LDAP / AD Connector (R3-02, ADR-Gated)
  // =========================================================================
  {
    id: "T1-F41-01",
    name: "[ADR-Gated] LDAP connector CRUD (POST/GET/DELETE /v1/ldap-connectors)",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-crud");

      try {
        const cRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cRes.status, 201, `POST /v1/ldap-connectors expected 201, got ${cRes.status}: ${cRes.text}`);
        ctx.assert.ok(!cRes.text.includes("bind-password-123"), "bind_password must not be echoed");

        const lRes = await ctx.http.get("/v1/ldap-connectors", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(lRes.status, 200, "GET /v1/ldap-connectors expected 200");
        ctx.assert.ok(!lRes.text.includes("bind-password-123"), "GET must not leak bind_password");
        const items = asArray(ctx, asRecord(ctx, lRes.json, "ldap list").items, "items");
        ctx.assert.ok(items.some((i) => (i as { connector_id?: string }).connector_id === connId), "missing created ldap connector");

        const dRes = await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(dRes.status, 204, "DELETE /v1/ldap-connectors expected 204");
      } finally {
        await ctx.http
          .delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, {
            useJar: false,
            headers: adminHeaders(adminToken),
          })
          .catch(() => {});
      }
    },
  },

  {
    id: "T1-F41-02",
    name: "[ADR-Gated] LDAP password bind & JIT account creation",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-jit");
      const uid = ctx.fixtures.username("bob");
      const email = `${uid}@monaca.test`;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f41-02");
        clientRowId = client.rowId;

        const seed = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "bob-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["Bob Lin"],
                  mail: [email],
                  sAMAccountName: [uid],
                },
              },
            ],
          },
          { useJar: false },
        );
        ctx.assert.equal(seed.status, 200, "LDAP seed expected 200");

        const cRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP JIT",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cRes.status, 201, "create ldap connector expected 201");

        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const loginRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "bob-password-123" },
        );
        ctx.assert.equal(loginRes.status, 200, `LDAP sign-in expected 200, got ${loginRes.status}: ${loginRes.text}`);
        const authCode = extractQueryParam(String(asRecord(ctx, loginRes.json, "ldap login").redirect_to ?? ""), "code", ctx.baseUrl);
        ctx.assert.ok(authCode, "LDAP sign-in missing code");

        const tok = await exchangeAuthCode(ctx, { code: authCode, verifier: auth.verifier, clientId: client.clientId });
        ctx.assert.equal(tok.claims.email, email, "LDAP JIT id_token email mismatch");

        const binds = await ldap.requests({ action: "bind" });
        const searches = await ldap.requests({ action: "search" });
        ctx.assert.ok(binds.some((b) => b.verified === true), "LDAP mock did not record successful bind");
        ctx.assert.ok(searches.length >= 1, "LDAP mock did not record search");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F41-03",
    name: "[ADR-Gated] LDAP group sync (memberOf -> Monaca groups)",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-grp");
      const uid = ctx.fixtures.username("ldev");
      const email = `${uid}@monaca.test`;
      const roleName = ctx.fixtures.prefix("ldap-r");
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f41-03");
        clientRowId = client.rowId;

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "LDAP mapped role", permissions: [] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, `create role expected 201, got ${rRes.status}`);
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("ldap-g"), description: "LDAP devs" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `create group expected 201, got ${gRes.status}`);
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");
        const bindRes = await ctx.http.postJson(`/v1/groups/${groupId}/roles/${roleId}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204, `bind group role expected 201/204, got ${bindRes.status}`);

        const seedRes = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "dev-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["LDAP Dev"],
                  mail: [email],
                  memberOf: ["cn=ldap-devs,ou=groups,dc=monaca,dc=test"],
                },
              },
            ],
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "LDAP seed expected 200");

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Groups",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            group_mappings: { "cn=ldap-devs,ou=groups,dc=monaca,dc=test": groupId },
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201, `create ldap connector expected 201, got ${connRes.status}`);

        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const loginRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "dev-password-123" },
        );
        ctx.assert.equal(loginRes.status, 200, "LDAP group login expected 200");
        const authCode = extractQueryParam(String(asRecord(ctx, loginRes.json, "login").redirect_to ?? ""), "code", ctx.baseUrl);
        ctx.assert.ok(authCode, "missing auth code");

        const tok = await exchangeAuthCode(ctx, { code: authCode, verifier: auth.verifier, clientId: client.clientId });
        const roles = asArray(ctx, tok.claims.roles, "id_token.roles").map(String);
        ctx.assert.includesItem(roles, roleName, "id_token missing LDAP-mapped group role");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteGroupSafe(ctx, adminToken, groupId);
        await deleteRoleSafe(ctx, adminToken, roleId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F41-04",
    name: "[ADR-Gated] LDAP directory sync & existing account update",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-sync");
      const uid = ctx.fixtures.username("lsync");
      const email = `${uid}@monaca.test`;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f41-04");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "sync-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["Initial Name"],
                  mail: [email],
                },
              },
            ],
          },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "LDAP seed expected 200");

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Sync",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201, `create ldap connector expected 201, got ${connRes.status}`);

        const auth1 = await beginAuthorize(ctx, { clientId: client.clientId });
        const l1 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth1.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "sync-password-123" },
        );
        ctx.assert.equal(l1.status, 200, "initial LDAP login expected 200");

        // Update CN in LDAP directory
        const patchEntry = await ctx.http.patchJson(
          `${ldap.controlUrl}/__mock/ldap/entry`,
          {
            dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
            attributes: {
              objectClass: ["top", "person", "inetOrgPerson"],
              uid: [uid],
              cn: ["Updated LDAP Name"],
              mail: [email],
            },
          },
          { useJar: false },
        );
        ctx.assert.equal(patchEntry.status, 200, "PATCH ldap mock entry expected 200");

        ctx.http.jar.clear();
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const l2 = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "sync-password-123" },
        );
        ctx.assert.equal(l2.status, 200, "second LDAP login expected 200");

        const accRes = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(email)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        const items = asArray(ctx, asRecord(ctx, accRes.json, "accounts").items, "items");
        const found = items.find((i) => (i as { email?: string }).email === email) as { display_name?: string } | undefined;
        ctx.assert.equal(found?.display_name, "Updated LDAP Name", "display_name not synced from LDAP");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T1-F41-05",
    name: "[ADR-Gated] requireBindForSearch service-bind authentication",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 1,
    kind: "positive",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-svc");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t1-f41-05");
        clientRowId = client.rowId;

        await ldap.setScenario({ allowAnonymous: false, requireBindForSearch: true });
        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Strict",
            url: ldap.baseUrl,
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(connRes.status, 201, `create ldap connector expected 201, got ${connRes.status}`);

        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const loginRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "alice-password-123" },
        );
        ctx.assert.equal(loginRes.status, 200, `strict service-bind LDAP login expected 200, got ${loginRes.status}`);

        const binds = await ldap.requests({ action: "bind" });
        const svcBind = binds.find(
          (b) => String(b.meta?.bindDn ?? "").toLowerCase().includes("cn=svc-bind") && b.meta?.resultCode === 0,
        );
        const userBind = binds.find(
          (b) => String(b.meta?.bindDn ?? "").toLowerCase().includes("uid=alice") && b.meta?.resultCode === 0,
        );
        ctx.assert.ok(svcBind, "connector did not bind as service account first");
        ctx.assert.ok(userBind, "connector did not bind as alice");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, "alice@monaca.test");
      }
    },
  },

];
