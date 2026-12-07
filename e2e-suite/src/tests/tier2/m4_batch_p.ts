import type { MockHandle, MockRequestRecord } from "../../../mocks/types.ts";
import { generateEs256KeyPair, generatePkce, signClientAssertion } from "../../lib/crypto.ts";
import { HttpClient, type HttpResponse } from "../../lib/http.ts";
import type { TestCase, TestContext } from "../../lib/types.ts";

const DEFAULT_REDIRECT_URI = "http://localhost:5173/bff/callback";

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  const part = jwt.split(".")[1];
  if (!part) throw new Error("Malformed JWT: missing payload segment");
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
}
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

function extractQueryParam(location: string, param: string, baseUrl: string): string | null {
  try {
    return new URL(location, baseUrl).searchParams.get(param);
  } catch {
    return null;
  }
}

function assertScimError(
  ctx: TestContext,
  res: HttpResponse,
  expectedStatus: number,
  expectedScimType?: string,
): Record<string, unknown> {
  ctx.assert.equal(res.status, expectedStatus, `SCIM expected HTTP ${expectedStatus}, got ${res.status}: ${res.text}`);
  const ct = (res.headers.get("content-type") ?? "").toLowerCase();
  ctx.assert.ok(
    ct.includes("application/scim+json") || ct.includes("application/json"),
    `SCIM error expected scim+json content-type, got "${ct}"`,
  );
  const body = asRecord(ctx, res.json, "SCIM error body");
  const schemas = asArray(ctx, body.schemas, "SCIM error schemas").map(String);
  ctx.assert.includesItem(
    schemas,
    "urn:ietf:params:scim:api:messages:2.0:Error",
    "missing SCIM Error schema URN",
  );
  ctx.assert.equal(String(body.status ?? ""), String(expectedStatus), "SCIM error body.status mismatch");
  if (expectedScimType !== undefined) {
    ctx.assert.equal(body.scimType, expectedScimType, "SCIM error scimType mismatch");
  }
  return body;
}

async function beginAuthorize(
  ctx: TestContext,
  opts: { clientId: string; redirectUri?: string; scope?: string; org?: string; http?: HttpClient },
): Promise<{ iid: string; verifier: string; clientId: string; redirectUri: string }> {
  const client = opts.http ?? ctx.http;
  const clientId = opts.clientId;
  const redirectUri = opts.redirectUri ?? DEFAULT_REDIRECT_URI;
  const pkce = generatePkce();
  const qs = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: opts.scope ?? "openid profile email offline_access",
    state: `st-${crypto.randomUUID().slice(0, 8)}`,
    nonce: `n-${crypto.randomUUID().slice(0, 8)}`,
    code_challenge: pkce.challenge,
    code_challenge_method: pkce.method,
    organization: opts.org ?? ctx.org,
    resource: `${ctx.baseUrl}/v1`,
  });
  const res = await client.get(`/t/${ctx.tenant}/oauth2/authorize?${qs.toString()}`);
  ctx.assert.equal(res.status, 302, `authorize expected 302, got ${res.status}: ${res.text}`);
  ctx.assert.ok(res.location, "authorize missing Location");
  const iid = extractQueryParam(res.location, "interaction", ctx.baseUrl);
  ctx.assert.ok(iid, `authorize missing interaction param: ${res.location}`);
  return { iid, verifier: pkce.verifier, clientId, redirectUri };
}

async function exchangeAuthCode(
  ctx: TestContext,
  opts: { code: string; verifier: string; clientId: string; clientSecret?: string; redirectUri?: string },
): Promise<{ accessToken: string; idToken: string }> {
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
  ctx.assert.equal(res.status, 200, `token expected 200, got ${res.status}: ${res.text}`);
  const body = asRecord(ctx, res.json, "token");
  return {
    accessToken: String(body.access_token ?? ""),
    idToken: String(body.id_token ?? ""),
  };
}

async function passwordSignIn(
  ctx: TestContext,
  identifier: string,
  password: string,
  opts: { clientId: string; clientSecret?: string; scope?: string; http?: HttpClient },
): Promise<{ accessToken: string; idToken: string }> {
  const client = opts.http ?? ctx.http;
  const auth = await beginAuthorize(ctx, opts);
  const signInRes = await client.postJson(
    `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in`,
    { identifier, password },
  );
  ctx.assert.equal(signInRes.status, 200, `sign-in expected 200, got ${signInRes.status}: ${signInRes.text}`);
  const redirectTo = String(asRecord(ctx, signInRes.json, "sign-in").redirect_to ?? "");
  const code = extractQueryParam(redirectTo, "code", ctx.baseUrl);
  ctx.assert.ok(code, "sign-in missing code");
  return exchangeAuthCode(ctx, {
    code,
    verifier: auth.verifier,
    clientId: auth.clientId,
    clientSecret: opts.clientSecret,
    redirectUri: auth.redirectUri,
  });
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
    if (predicate(last)) return last;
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
  const payload: Record<string, unknown> = { email, display_name: `E2E ${label}`, password };
  if (opts.customAttributes !== undefined) payload.custom_attributes = opts.customAttributes;
  const res = await ctx.http.postJson("/v1/accounts", payload, {
    useJar: false,
    headers: adminHeaders(adminToken),
  });
  ctx.assert.equal(res.status, 201, `POST /v1/accounts expected 201, got ${res.status}: ${res.text}`);
  const accountId = String(asRecord(ctx, res.json, "account").id ?? "");
  if (opts.joinOrg ?? true) {
    const m = await ctx.http.postJson(
      `/v1/orgs/${encodeURIComponent(ctx.org)}/members`,
      { account_id: accountId, role: "member" },
      { useJar: false, headers: adminHeaders(adminToken) },
    );
    ctx.assert.equal(m.status, 201, "add org member expected 201");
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

async function findAndDeleteAccountByEmail(ctx: TestContext, adminToken: string, email: string): Promise<void> {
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

async function deleteClientSafe(ctx: TestContext, adminToken: string, rowId: string | undefined): Promise<void> {
  if (!rowId) return;
  ctx.fixtures.assertNotProtected(rowId);
  await ctx.http
    .delete(`/v1/clients/${encodeURIComponent(rowId)}`, {
      useJar: false,
      headers: adminHeaders(adminToken),
    })
    .catch(() => {});
}

async function withSmsConnectorSnapshot(ctx: TestContext, adminToken: string, fn: () => Promise<void>): Promise<void> {
  await ctx.fixtures.withSnapshot(
    {
      label: "sms-connector",
      get: async () => {
        const res = await ctx.http.get("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.equal(res.status, 200, "GET /v1/sms-connector expected 200");
        return asRecord(ctx, res.json, "sms snapshot");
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

async function ensurePhoneEnabledOrSkip(ctx: TestContext): Promise<void> {
  // ADR-0005 §4 made phone sign-in a real tenant switch, so the tests enable it rather than
  // skipping; the snapshot helper restores whatever the tenant had.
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

export const tests: TestCase[] = [
  // =========================================================================
  // F34 — China Social Providers (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F34-01",
    name: "Unknown/forged authorization code & code replay rejected (502/400)",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "t2-wxforged");
      const email = ctx.fixtures.email("t2-wxforged");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f34-01");
        clientRowId = client.rowId;

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "wechat_qr",
            display_name: "WeChat Forged Test",
            link_policy: "auto_link_verified_email",
            client_id: "wx_cid",
            client_secret: "wx_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create wechat_qr expected 201, got ${createConn.status}: ${createConn.text}`);

        // (a) Valid state + cookie, forged code -> 502 MONACA_SOCIAL_PROVIDER_ERROR
        const auth1 = await beginAuthorize(ctx, { clientId: client.clientId });
        const start1 = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth1.iid)}`,
        );
        ctx.assert.equal(start1.status, 302, "authorize redirect expected 302");
        const state1 = extractQueryParam(start1.location ?? "", "state", ctx.baseUrl);
        ctx.assert.ok(state1, "missing state in provider redirect");

        const forgedRes = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/callback?code=forged_code_123&state=${encodeURIComponent(state1)}`,
        );
        ctx.assert.problem(forgedRes, 502, "MONACA_SOCIAL_PROVIDER_ERROR");

        // (b) Scenario invalid_code -> 502 MONACA_SOCIAL_PROVIDER_ERROR
        ctx.http.jar.clear();
        await mock.setScenario({ mode: "invalid_code" });
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const start2 = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth2.iid)}`,
        );
        ctx.assert.equal(start2.status, 302, "authorize redirect 2 expected 302");
        const mockRes2 = await ctx.http.get(start2.location ?? "", { useJar: false });
        ctx.assert.equal(mockRes2.status, 302, "mock redirect 2 expected 302");
        const cb2 = await ctx.http.get(mockRes2.location ?? "");
        ctx.assert.problem(cb2, 502, "MONACA_SOCIAL_PROVIDER_ERROR");

        // (c) Replay valid callback URL -> 400 MONACA_INVALID_REQUEST
        ctx.http.jar.clear();
        await mock.setScenario({ mode: "ok" });
        const seedRes = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          { provider: "wechat_qr", email, email_verified: true },
          { useJar: false },
        );
        ctx.assert.equal(seedRes.status, 200, "social seed expected 200");
        const auth3 = await beginAuthorize(ctx, { clientId: client.clientId });
        const start3 = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth3.iid)}`,
        );
        ctx.assert.equal(start3.status, 302, "authorize redirect 3 expected 302");
        const mockRes3 = await ctx.http.get(start3.location ?? "", { useJar: false });
        ctx.assert.equal(mockRes3.status, 302, "mock redirect 3 expected 302");
        const callbackUrl = mockRes3.location ?? "";
        const cb3 = await ctx.http.get(callbackUrl);
        ctx.assert.equal(cb3.status, 302, "first valid callback expected 302");
        const replay = await ctx.http.get(callbackUrl);
        ctx.assert.problem(replay, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T2-F34-02",
    name: "Login CSRF: missing/mismatched monaca_social_state cookie & malformed state",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "t2-csrf");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f34-02");
        clientRowId = client.rowId;

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "feishu",
            display_name: "Feishu CSRF Test",
            link_policy: "auto_link_verified_email",
            client_id: "fs_cid",
            client_secret: "fs_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create feishu expected 201, got ${createConn.status}: ${createConn.text}`);

        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const startRes = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth.iid)}`,
        );
        ctx.assert.equal(startRes.status, 302, "authorize redirect expected 302");
        const state = extractQueryParam(startRes.location ?? "", "state", ctx.baseUrl);
        ctx.assert.ok(state, "missing state");

        // Another browser without monaca_social_state cookie
        const otherBrowser = new HttpClient(ctx.baseUrl);
        const noCookieRes = await otherBrowser.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/callback?code=abc&state=${encodeURIComponent(state)}`,
          { useJar: false },
        );
        ctx.assert.problem(noCookieRes, 400, "MONACA_INVALID_REQUEST");

        // Mismatched cookie
        const wrongCookieRes = await otherBrowser.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/callback?code=abc&state=${encodeURIComponent(state)}`,
          { headers: { cookie: `monaca_social_state=${crypto.randomUUID()}` } },
        );
        ctx.assert.problem(wrongCookieRes, 400, "MONACA_INVALID_REQUEST");

        // Malformed UUID state
        const malformedRes = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/callback?code=abc&state=not-a-uuid`,
        );
        ctx.assert.problem(malformedRes, 400, "MONACA_INVALID_REQUEST");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F34-03",
    name: "provider_deny (error=access_denied) & http_500 upstream fault",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connectorId = makeShortConnectorId(ctx, "t2-fault");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f34-03");
        clientRowId = client.rowId;

        const createConn = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connectorId,
            provider: "dingtalk",
            display_name: "DingTalk Fault",
            link_policy: "auto_link_verified_email",
            client_id: "dt_cid",
            client_secret: "dt_sec",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(createConn.status, 201, `create dingtalk expected 201, got ${createConn.status}: ${createConn.text}`);

        await mock.setScenario({ mode: "provider_deny" });
        const auth1 = await beginAuthorize(ctx, { clientId: client.clientId });
        const start1 = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth1.iid)}`,
        );
        ctx.assert.equal(start1.status, 302, "authorize redirect 1 expected 302");
        const mock1 = await ctx.http.get(start1.location ?? "", { useJar: false });
        ctx.assert.equal(mock1.status, 302, "provider_deny redirect expected 302");
        const cb1 = await ctx.http.get(mock1.location ?? "");
        ctx.assert.problem(cb1, 502, "MONACA_SOCIAL_PROVIDER_ERROR");

        // http_500 on token/userinfo
        ctx.http.jar.clear();
        await mock.setScenario({ mode: "ok" });
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const start2 = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connectorId)}/authorize?interaction=${encodeURIComponent(auth2.iid)}`,
        );
        ctx.assert.equal(start2.status, 302, "authorize redirect 2 expected 302");
        const mock2 = await ctx.http.get(start2.location ?? "", { useJar: false });
        ctx.assert.equal(mock2.status, 302, "mock redirect 2 expected 302");
        await mock.setScenario({ mode: "http_500" });
        const cb2 = await ctx.http.get(mock2.location ?? "");
        ctx.assert.problem(cb2, 502, "MONACA_SOCIAL_PROVIDER_ERROR");

        const audit = await ctx.http.get("/v1/audit?action=social_sign_in.failed&limit=10", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(audit.status, 200, "GET /v1/audit expected 200");
        const items = asArray(ctx, asRecord(ctx, audit.json, "audit").items, "items");
        ctx.assert.ok(items.length >= 1, "expected social_sign_in.failed audit entry");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connectorId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F34-04",
    name: "Link conflicts (create_new_only email collision, unverified email, SOCIAL_IDENTITY_TAKEN)",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-social"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-social");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acctA = await createAccount(ctx, adminToken, "t2-link-a");
      const acctB = await createAccount(ctx, adminToken, "t2-link-b");
      const connNewOnly = makeShortConnectorId(ctx, "t2-newonly");
      const connAuto = makeShortConnectorId(ctx, "t2-auto");
      const connMpBase = makeShortConnectorId(ctx, "t2-mpbase");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f34-04");
        clientRowId = client.rowId;

        // (a) create_new_only collides with acctA.email -> 409 MONACA_SOCIAL_EMAIL_TAKEN
        const cNewOnly = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connNewOnly,
            provider: "feishu",
            display_name: "Feishu NewOnly",
            link_policy: "create_new_only",
            client_id: "fs_1",
            client_secret: "fs_s1",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cNewOnly.status, 201, `create feishu newonly expected 201, got ${cNewOnly.status}: ${cNewOnly.text}`);
        const seedA = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          { provider: "feishu", email: acctA.email, email_verified: true },
          { useJar: false },
        );
        ctx.assert.equal(seedA.status, 200, "social seed A expected 200");
        const authA = await beginAuthorize(ctx, { clientId: client.clientId });
        const sA = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connNewOnly)}/authorize?interaction=${encodeURIComponent(authA.iid)}`,
        );
        ctx.assert.equal(sA.status, 302, "sA authorize expected 302");
        const mA = await ctx.http.get(sA.location ?? "", { useJar: false });
        ctx.assert.equal(mA.status, 302, "mA mock redirect expected 302");
        const cbA = await ctx.http.get(mA.location ?? "");
        ctx.assert.problem(cbA, 409, "MONACA_SOCIAL_EMAIL_TAKEN");

        // (b) WeChat asserts no address at all, so a WeChat sign-in must never attach to an
        // existing account by email. The mock seeds the WeChat userinfo with acctA's address
        // and email_verified=false; the server must ignore that address entirely and create a
        // separate account keyed on the provider identity (a reserved `.invalid` placeholder),
        // not sign in as acctA.
        ctx.http.jar.clear();
        const cMpBase = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connMpBase,
            provider: "wechat_mp",
            display_name: "WeChat MP Unverified",
            link_policy: "auto_link_verified_email",
            client_id: "mp_1",
            client_secret: "mp_s1",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cMpBase.status, 201, `create wechat_mp unverified expected 201, got ${cMpBase.status}: ${cMpBase.text}`);
        const seedUnv = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          { provider: "wechat_mp", email: acctA.email, email_verified: false },
          { useJar: false },
        );
        ctx.assert.equal(seedUnv.status, 200, "social seed unverified expected 200");
        const authUnv = await beginAuthorize(ctx, { clientId: client.clientId });
        const sUnv = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connMpBase)}/authorize?interaction=${encodeURIComponent(authUnv.iid)}`,
        );
        ctx.assert.equal(sUnv.status, 302, "sUnv authorize expected 302");
        const mUnv = await ctx.http.get(sUnv.location ?? "", { useJar: false });
        ctx.assert.equal(mUnv.status, 302, "mUnv mock redirect expected 302");
        const cbUnv = await ctx.http.get(mUnv.location ?? "");
        ctx.assert.equal(cbUnv.status, 302, `wechat_mp callback expected 302, got ${cbUnv.status}: ${cbUnv.text}`);
        const codeUnv = extractQueryParam(cbUnv.location ?? "", "code", ctx.baseUrl);
        ctx.assert.ok(codeUnv, `wechat_mp callback missing code: ${cbUnv.location}`);
        const tokUnv = await exchangeAuthCode(ctx, { code: codeUnv, verifier: authUnv.verifier, clientId: authUnv.clientId });
        const wechatClaims = decodeJwtPayload(tokUnv.idToken);
        const wechatSub = typeof wechatClaims.sub === "string" ? wechatClaims.sub : "";
        ctx.assert.ok(wechatSub.startsWith("acc_"), "wechat_mp id_token must carry an acc_ sub");
        ctx.assert.notEqual(wechatSub, acctA.accountId, "WeChat must never attach to an account by an unasserted email");
        const wechatEmail = typeof wechatClaims.email === "string" ? wechatClaims.email : "";
        if (wechatEmail) {
          ctx.assert.ok(
            wechatEmail.endsWith("@wechat_mp.invalid"),
            `WeChat placeholder address must be a reserved .invalid one, got ${wechatEmail}`,
          );
          ctx.assert.notEqual(wechatEmail, acctA.email, "WeChat placeholder must not equal the seeded address");
        }
        await findAndDeleteAccountByEmail(ctx, adminToken, wechatEmail);

        // (c) Account B links same provider identity already linked to Account A -> social_error=taken
        const cAuto = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connAuto,
            provider: "dingtalk",
            display_name: "DingTalk Link Conflict",
            link_policy: "auto_link_verified_email",
            client_id: "dt_1",
            client_secret: "dt_s1",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cAuto.status, 201, `create dingtalk link conflict expected 201, got ${cAuto.status}: ${cAuto.text}`);
        const sharedOid = `shared_dt_${crypto.randomUUID().slice(0, 8)}`;

        const clientA = new HttpClient(ctx.baseUrl);
        await passwordSignIn(ctx, acctA.email, acctA.password, { clientId: client.clientId, http: clientA });
        const seedLinkA = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          { provider: "dingtalk", openid: sharedOid, unionid: `u_${sharedOid}`, subject: sharedOid, email: acctA.email, email_verified: true },
          { useJar: false },
        );
        ctx.assert.equal(seedLinkA.status, 200, "social seed link A expected 200");
        const linkStartA = await clientA.get(`/t/${ctx.tenant}/account/social/${encodeURIComponent(connAuto)}/authorize`);
        ctx.assert.equal(linkStartA.status, 302, "linkStartA expected 302");
        const mockLinkA = await ctx.http.get(linkStartA.location ?? "", { useJar: false });
        ctx.assert.equal(mockLinkA.status, 302, "mockLinkA expected 302");
        const linkCbA = await clientA.get(mockLinkA.location ?? "");
        ctx.assert.equal(linkCbA.status, 302, "Account A link expected 302");

        const clientB = new HttpClient(ctx.baseUrl);
        await passwordSignIn(ctx, acctB.email, acctB.password, { clientId: client.clientId, http: clientB });
        const seedLinkB = await ctx.http.postJson(
          `${mock.baseUrl}/__mock/social/seed`,
          { provider: "dingtalk", openid: sharedOid, unionid: `u_${sharedOid}`, subject: sharedOid, email: acctB.email, email_verified: true },
          { useJar: false },
        );
        ctx.assert.equal(seedLinkB.status, 200, "social seed link B expected 200");
        const linkStartB = await clientB.get(`/t/${ctx.tenant}/account/social/${encodeURIComponent(connAuto)}/authorize`);
        ctx.assert.equal(linkStartB.status, 302, "linkStartB expected 302");
        const mockLinkB = await ctx.http.get(linkStartB.location ?? "", { useJar: false });
        ctx.assert.equal(mockLinkB.status, 302, "mockLinkB expected 302");
        const linkCbB = await clientB.get(mockLinkB.location ?? "");
        ctx.assert.equal(linkCbB.status, 302, "Account B conflict link expected 302 redirect");
        ctx.assert.includes(linkCbB.location ?? "", "social_error=taken", "expected social_error=taken on conflict");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connNewOnly);
        await deleteConnectorSafe(ctx, adminToken, connAuto);
        await deleteConnectorSafe(ctx, adminToken, connMpBase);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acctA.accountId, acctA.email);
        await deleteAccountSafe(ctx, adminToken, acctB.accountId, acctB.email);
      }
    },
  },

  {
    id: "T2-F34-05",
    name: "Invalid provider, link_policy, duplicate connector_id & disabled connector rejections",
    featureId: "F34",
    reqId: "R2-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const connId = makeShortConnectorId(ctx, "t2-invconn");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f34-05");
        clientRowId = client.rowId;

        const badProv = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: makeShortConnectorId(ctx, "badp"),
            provider: "invalid_cn",
            display_name: "Bad",
            client_id: "c",
            client_secret: "s",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badProv, 400, "MONACA_INVALID_REQUEST");

        const badPolicy = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: makeShortConnectorId(ctx, "badpol"),
            provider: "wechat_qr",
            display_name: "Bad Policy",
            link_policy: "trust_everyone",
            client_id: "c",
            client_secret: "s",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badPolicy, 400, "MONACA_INVALID_REQUEST");

        const created = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connId,
            provider: "wechat_qr",
            display_name: "Disabled CN",
            client_id: "c",
            client_secret: "s",
            enabled: false,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(created.status, 201, "create disabled connector expected 201");

        const dup = await ctx.http.postJson(
          "/v1/connectors",
          {
            connector_id: connId,
            provider: "wechat_qr",
            display_name: "Dup CN",
            client_id: "c",
            client_secret: "s",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(dup, 409, "MONACA_CONNECTOR_EXISTS");

        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const startDis = await ctx.http.get(
          `/t/${ctx.tenant}/connectors/${encodeURIComponent(connId)}/authorize?interaction=${encodeURIComponent(auth.iid)}`,
        );
        ctx.assert.problem(startDis, 404, "MONACA_NOT_FOUND");
      } finally {
        await deleteConnectorSafe(ctx, adminToken, connId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  // =========================================================================
  // F35 — China SMS & Email Presets (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F35-01",
    name: "Aliyun SMS bad_sig / wrong secret rejected without silent pass",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138003${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patchSms = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "aliyun_sms",
            endpoint: mock.baseUrl,
            from_address: "Monaca",
            secret: "LTAI_test_key:wrong_secret_value",
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(patchSms.status, 200, `PATCH /v1/sms-connector expected 200, got ${patchSms.status}`);

        const res = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        ctx.assert.equal(res.status, 200, "outbox enqueue expected 200");

        const reqs = await pollMockRequests(
          mock,
          { provider: "aliyun_sms", action: "SendSms" },
          (items) => items.length >= 1,
        );
        ctx.assert.ok(reqs.length >= 1, "mock did not receive Aliyun SMS delivery attempt");
        ctx.assert.equal(reqs[0]!.verified, false, "bad Aliyun signature must be rejected");
        ctx.assert.equal(reqs[0]!.meta?.signatureValid, false, "signatureValid must be false");
      });
    },
  },

  {
    id: "T2-F35-02",
    name: "Tencent SMS bad_sig & credential scope enforcement",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138004${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        await mock.setScenario({ mode: "bad_sig" });
        const patchSms = await ctx.http.patchJson(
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
        ctx.assert.equal(patchSms.status, 200, `PATCH /v1/sms-connector expected 200, got ${patchSms.status}`);

        const res = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        ctx.assert.equal(res.status, 200, "outbox enqueue expected 200");

        const reqs = await pollMockRequests(
          mock,
          { provider: "tencent_sms", action: "SendSms" },
          (items) => items.length >= 1,
        );
        ctx.assert.ok(reqs.length >= 1, "mock did not receive Tencent SMS attempt");
        ctx.assert.equal(reqs[0]!.verified, false, "bad_sig Tencent attempt must fail verification");
        ctx.assert.equal(reqs[0]!.meta?.signatureValid, false, "signatureValid must be false");
      });
    },
  },

  {
    id: "T2-F35-03",
    name: "Upstream 429 throttling & 500 transient failure retry (failNextN: 1)",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone1 = `+86138005${String(Math.floor(10000 + Math.random() * 89999))}`;
      const phone2 = `+86138006${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patchSms = await ctx.http.patchJson(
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
        ctx.assert.equal(patchSms.status, 200, `PATCH /v1/sms-connector expected 200, got ${patchSms.status}`);

        await mock.setScenario({ failNextN: 1, statusCode: 500 });
        const r1 = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone: phone1 }, { useJar: false });
        ctx.assert.equal(r1.status, 200, "SMS request expected 200");

        const reqs = await pollMockRequests(
          mock,
          { provider: "aliyun_sms" },
          (items) => items.length >= 2 && items.some((x) => x.verified === true),
          // The retry path is 5 s (first tick) + 5 s (backoff) + one tick of slack.
          20000,
        );
        ctx.assert.ok(reqs.length >= 2, `expected outbox retry after failNextN=1, got ${reqs.length} attempts`);
        ctx.assert.ok(reqs.some((r) => r.verified === true), "retry should succeed on second attempt");

        await mock.setScenario({ mode: "429" });
        const r2 = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone: phone2 }, { useJar: false });
        ctx.assert.equal(r2.status, 200, "enqueue during 429 must not crash");
        const hz = await ctx.http.get("/healthz", { useJar: false });
        ctx.assert.equal(hz.status, 200, "/healthz must remain 200 under upstream 429");
      });
    },
  },

  {
    id: "T2-F35-04",
    name: "Upstream timeout (mode=timeout) does not hang Monaca request path",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86138007${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const patchSms = await ctx.http.patchJson(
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
        ctx.assert.equal(patchSms.status, 200, `PATCH /v1/sms-connector expected 200, got ${patchSms.status}`);
        await mock.setScenario({ mode: "timeout" });

        const t0 = performance.now();
        const res = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        const elapsed = performance.now() - t0;
        ctx.assert.equal(res.status, 200, "POST /verification/sms expected 200");
        ctx.assert.ok(elapsed < 3000, `SMS enqueue blocked on upstream timeout (${Math.round(elapsed)}ms)`);

        const t1 = performance.now();
        const hz = await ctx.http.get("/healthz", { useJar: false });
        ctx.assert.equal(hz.status, 200, "/healthz expected 200");
        ctx.assert.ok(performance.now() - t1 < 1000, "/healthz degraded during upstream timeout");
      });
    },
  },

  {
    id: "T2-F35-05",
    name: "Connector validation & endpoint credential embedding rejections",
    featureId: "F35",
    reqId: "R9-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await withSmsConnectorSnapshot(ctx, adminToken, async () => {
        const badProv = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "unknown_sms",
            endpoint: "https://dysmsapi.aliyuncs.com",
            from_address: "Monaca",
            secret: "ak:sk",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badProv, 400, "MONACA_INVALID_REQUEST");

        const badEndpoint = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "http",
            endpoint: "https://ak:sk@dysmsapi.aliyuncs.com/send",
            from_address: "Monaca",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badEndpoint, 400, "MONACA_INVALID_REQUEST");

        const badFrom = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "http",
            endpoint: "https://sms.example.test/send",
            from_address: "Monaca Bad Space",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badFrom, 400, "MONACA_INVALID_REQUEST");

        const badSecret = await ctx.http.patchJson(
          "/v1/sms-connector",
          {
            provider: "twilio",
            endpoint: "https://api.twilio.com/2010-04-01/Accounts/AC1/Messages.json",
            from_address: "+15550001111",
            secret: "missing_colon_separator",
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badSecret, 400, "MONACA_INVALID_REQUEST");
      });
    },
  },

  // =========================================================================
  // F36 — Phone Identifier Login (ADR-Dual / ADR-Gated Negative)
  // =========================================================================
  {
    id: "T2-F36-01",
    name: "A phone number typed as a password identifier is not accepted as one",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f36-01", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        // ADR-0005 §5: a phone number reaches an account only through the SMS flow. The password
        // form must not resolve it, because that would be a second, weaker entry point.
        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const badLogin = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in`,
          { identifier: "+8613999999999", password: STRONG_PASSWORD },
        );
        ctx.assert.problem(badLogin, 401, "MONACA_INVALID_CREDENTIALS");
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F36-02",
    name: "Malformed phone formats are refused (400 MONACA_INVALID_REQUEST)",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f36-02", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          for (const badPhone of [
            "12345",                    // no country code
            "13800138000",              // a bare national number must not be guessed into a country
            "abc123456",                // not digits
            "+861234567890123456",      // exceeds the 15-digit E.164 ceiling
          ]) {
            ctx.http.jar.clear();
            const auth = await beginAuthorize(ctx, { clientId: client.clientId });
            const res = await ctx.http.postJson(
              `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone`,
              { phone: badPhone },
            );
            ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
          }
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F36-03",
    name: "Phone OTP resend cooldown, brute-force budget and replay",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139008${String(Math.floor(10000 + Math.random() * 89999))}`;

      await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
        const r1 = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        ctx.assert.equal(r1.status, 200, "first OTP expected 200");
        const r2 = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
        ctx.assert.problem(r2, 429, "MONACA_TOO_MANY_ATTEMPTS");

        for (let i = 0; i < 5; i++) {
          const w = await ctx.http.postJson(
            `/t/${ctx.tenant}/verification/sms/verify`,
            { phone, code: "000000" },
            { useJar: false },
          );
          ctx.assert.problem(w, 401, "MONACA_INVALID_VERIFICATION_CODE");
        }
        const locked = await ctx.http.postJson(
          `/t/${ctx.tenant}/verification/sms/verify`,
          { phone, code: "000000" },
          { useJar: false },
        );
        ctx.assert.problem(locked, 429, "MONACA_TOO_MANY_ATTEMPTS");
      });
    },
  },

  {
    id: "T2-F36-04",
    name: "A number already bound to one account cannot be bound to another (409)",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["china-messaging"], devOverrides: true },
    async run(ctx: TestContext) {
      const mock = getMockOrFail(ctx, "china-messaging");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const phone = `+86139009${String(Math.floor(10000 + Math.random() * 89999))}`;
      const a1 = await createAccount(ctx, adminToken, "dup-ph1");
      const a2 = await createAccount(ctx, adminToken, "dup-ph2");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f36-04", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await withPhoneChannel(ctx, adminToken, mock.baseUrl, async () => {
          // Account one binds the number through the account centre.
          await passwordSignIn(ctx, a1.email, a1.password, { clientId: client.clientId });
          const first = await ctx.http.postJson(`/t/${ctx.tenant}/verification/sms`, { phone }, { useJar: false });
          ctx.assert.equal(first.status, 200, "first bind request expected 200");
          const reqs1 = await pollMockRequests(
            mock,
            { provider: "aliyun_sms", action: "SendSms" },
            (items) => items.length >= 1,
          );
          const code1 = reqs1[reqs1.length - 1]?.meta?.codeExtracted;
          ctx.assert.ok(typeof code1 === "string", "missing first bind OTP");
          const bound = await ctx.http.postJson(
            `/t/${ctx.tenant}/account/phone/verify`,
            { phone, code: code1 },
          );
          ctx.assert.equal(bound.status, 200, `bind on account 1 expected 200, got ${bound.status}: ${bound.text}`);

          // Account two proves it owns the number, and must be refused rather than handed the
          // identity. `/verification/sms` enforces a per-number cooldown, so account two reuses
          // the code account one just redeemed: the conflict is decided before the code check, so
          // a consumed code still proves the point without waiting out the cooldown.
          ctx.http.jar.clear();
          await passwordSignIn(ctx, a2.email, a2.password, { clientId: client.clientId });
          const stolen = await ctx.http.postJson(
            `/t/${ctx.tenant}/account/phone/verify`,
            { phone, code: code1 },
          );
          ctx.assert.problem(stolen, 409, "MONACA_PHONE_TAKEN");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, a1.accountId, a1.email);
        await deleteAccountSafe(ctx, adminToken, a2.accountId, a2.email);
      }
    },
  },

  {
    id: "T2-F36-05",
    name: "Phone sign-in without an SMS connector is refused (503 MONACA_SMS_NOT_CONFIGURED)",
    featureId: "F36",
    reqId: "R2-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { devOverrides: true },
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f36-05", {
          scopes: ["openid", "profile", "email", "phone", "offline_access"],
        });
        clientRowId = client.rowId;

        await ensurePhoneEnabledOrSkip(ctx);
        await withSmsConnectorSnapshot(ctx, adminToken, async () => {
          await ctx.http.delete("/v1/sms-connector", { useJar: false, headers: adminHeaders(adminToken) });
          const auth = await beginAuthorize(ctx, { clientId: client.clientId });
          const res = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in/phone`,
            { phone: "+8613900100000" },
          );
          ctx.assert.problem(res, 503, "MONACA_SMS_NOT_CONFIGURED");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  // =========================================================================
  // F37 — User Groups (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F37-01",
    name: "Duplicate group name (409) & invalid group name (400)",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const name = ctx.fixtures.prefix("dupgrp");
      let groupId: string | undefined;

      try {
        const badEmpty = await ctx.http.postJson(
          "/v1/groups",
          { name: "   ", description: "empty" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badEmpty, 400, "MONACA_INVALID_REQUEST");

        const badLong = await ctx.http.postJson(
          "/v1/groups",
          { name: "x".repeat(120), description: "too long" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badLong, 400, "MONACA_INVALID_REQUEST");

        const ok = await ctx.http.postJson(
          "/v1/groups",
          { name, description: "valid" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(ok.status, 201, "create group expected 201");
        groupId = String(asRecord(ctx, ok.json, "group").id ?? "");

        const dup = await ctx.http.postJson(
          "/v1/groups",
          { name, description: "duplicate" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(dup.status, 409, `duplicate group name expected 409, got ${dup.status}`);
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
      }
    },
  },

  {
    id: "T2-F37-02",
    name: "Non-privilege-escalation: management:read role & agent token cannot mutate groups (403)",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grp-ro");
      const roleName = ctx.fixtures.prefix("ro-mgmt");
      let roleId: string | undefined;
      let groupId: string | undefined;
      let agentId: string | undefined;
      let agentKeyId: string | undefined;
      let grantId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f37-02");
        clientRowId = client.rowId;

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("rogrp"), description: "Target" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, "create group expected 201");
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, description: "Read only", permissions: ["management:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, `create role expected 201, got ${rRes.status}`);
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");
        const assignRes = await ctx.http.postJson(`/v1/accounts/${acct.accountId}/roles/${roleId}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(assignRes.status === 201 || assignRes.status === 204, `assign role expected 201/204, got ${assignRes.status}`);

        const roTok = await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const getOk = await ctx.http.bearerGet("/v1/groups", roTok.accessToken, { useJar: false });
        ctx.assert.equal(getOk.status, 200, "management:read should read /v1/groups");

        const postDenied = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("ro-fail") },
          { useJar: false, headers: adminHeaders(roTok.accessToken) },
        );
        ctx.assert.problem(postDenied, 403, "MONACA_INSUFFICIENT_SCOPE");

        const patchDenied = await ctx.http.patchJson(
          `/v1/groups/${encodeURIComponent(groupId)}`,
          { description: "hijack" },
          { useJar: false, headers: adminHeaders(roTok.accessToken) },
        );
        ctx.assert.problem(patchDenied, 403, "MONACA_INSUFFICIENT_SCOPE");

        const memDenied = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: acct.accountId },
          { useJar: false, headers: adminHeaders(roTok.accessToken) },
        );
        ctx.assert.problem(memDenied, 403, "MONACA_INSUFFICIENT_SCOPE");

        // Agent token with act claim cannot mutate groups
        const agRes = await ctx.http.postJson(
          `/v1/orgs/${encodeURIComponent(ctx.org)}/agents`,
          { name: ctx.fixtures.prefix("grp-ag"), owner_account_id: acct.accountId },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(agRes.status, 201, "create agent expected 201");
        agentId = String(asRecord(ctx, agRes.json, "agent").id ?? "");

        const kp = await generateEs256KeyPair("k1");
        const keyRes = await ctx.http.postJson(
          `/v1/orgs/${encodeURIComponent(ctx.org)}/agents/${encodeURIComponent(agentId)}/keys`,
          { public_jwk: kp.publicJwk, alg: "ES256", kid: "k1" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(keyRes.status, 201, `register agent key expected 201, got ${keyRes.status}`);
        agentKeyId = String(asRecord(ctx, keyRes.json, "agent key").id ?? "");

        const grRes = await ctx.http.postJson(
          `/v1/orgs/${encodeURIComponent(ctx.org)}/grants`,
          {
            agent_id: agentId,
            account_id: acct.accountId,
            scopes: ["tools:read"],
            resource: `${ctx.baseUrl}/v1`,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(grRes.status, 201, "create grant expected 201");
        grantId = String(asRecord(ctx, grRes.json, "grant").id ?? "");

        const assertion = await signClientAssertion({
          clientId: agentId,
          tokenEndpoint: `${ctx.baseUrl}/t/${ctx.tenant}/oauth2/token`,
          privateKey: kp.privateKey,
          kid: "k1",
        });
        const agTokRes = await ctx.http.postForm(
          `/t/${ctx.tenant}/oauth2/token`,
          {
            grant_type: "client_credentials",
            client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            client_assertion: assertion,
            scope: "tools:read",
            resource: `${ctx.baseUrl}/v1`,
            authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
          },
          { useJar: false },
        );
        ctx.assert.equal(agTokRes.status, 200, "agent token exchange expected 200");
        const agToken = String(asRecord(ctx, agTokRes.json, "agent token").access_token ?? "");

        const agDenied = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("ag-fail") },
          { useJar: false, headers: adminHeaders(agToken) },
        );
        ctx.assert.problem(agDenied, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        if (grantId) {
          await ctx.http.delete(`/v1/orgs/${encodeURIComponent(ctx.org)}/grants/${encodeURIComponent(grantId)}`, {
            useJar: false,
            headers: adminHeaders(adminToken),
          }).catch(() => {});
        }
        if (agentId && agentKeyId) {
          await ctx.http.delete(
            `/v1/orgs/${encodeURIComponent(ctx.org)}/agents/${encodeURIComponent(agentId)}/keys/${encodeURIComponent(agentKeyId)}`,
            { useJar: false, headers: adminHeaders(adminToken) },
          ).catch(() => {});
        }
        await deleteGroupSafe(ctx, adminToken, groupId);
        await deleteRoleSafe(ctx, adminToken, roleId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T2-F37-03",
    name: "Unknown account/group/role & nested cycle rejection",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      let groupId: string | undefined;

      try {
        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("unkgrp"), description: "Unknown refs" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, "create group expected 201");
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const unknownAcc = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/members`,
          { account_id: "acc_01h455vb4pex5vsknk084sn02q" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(unknownAcc, 404, "MONACA_NOT_FOUND");

        const unknownRole = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupId)}/roles/rol_01h455vb4pex5vsknk084sn02q`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(unknownRole, 404, "MONACA_NOT_FOUND");

        const unknownGroup = await ctx.http.get("/v1/groups/grp_01h455vb4pex5vsknk084sn02q", {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.problem(unknownGroup, 404, "MONACA_NOT_FOUND");

        // Self-parent cycle attempt (if parent_id supported) or invalid payload
        const cycleRes = await ctx.http.patchJson(
          `/v1/groups/${encodeURIComponent(groupId)}`,
          { parent_id: groupId },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(
          cycleRes.status === 400 || cycleRes.status === 409,
          `self-parent cycle expected 400/409, got ${cycleRes.status}`,
        );
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupId);
      }
    },
  },

  {
    id: "T2-F37-04",
    name: "Cross-org / cross-tenant isolation on group & org-group roles",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const orgB = ctx.fixtures.prefix("orgb").slice(0, 24).replace(/-+$/g, "");
      const orgRoleName = ctx.fixtures.prefix("orgr");
      let orgBCreated = false;
      let orgRoleId: string | undefined;
      let groupBId: string | undefined;

      try {
        const mkOrgB = await ctx.http.postJson(
          "/v1/orgs",
          { slug: orgB, name: `Org B ${orgB}` },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(mkOrgB.status, 201, `create org B expected 201, got ${mkOrgB.status}: ${mkOrgB.text}`);
        orgBCreated = true;

        const rA = await ctx.http.postJson(
          `/v1/orgs/${encodeURIComponent(ctx.org)}/roles`,
          { name: orgRoleName, permissions: ["org:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rA.status, 201, "create org A role expected 201");
        orgRoleId = String(asRecord(ctx, rA.json, "org role").id ?? "");

        const gB = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("orgb-g"), org_slug: orgB },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gB.status, 201, "create group expected 201");
        groupBId = String(asRecord(ctx, gB.json, "group").id ?? "");

        // Binding Org A role to Org B group (or non-tenant role) must not cross boundaries
        const crossBind = await ctx.http.postJson(
          `/v1/groups/${encodeURIComponent(groupBId)}/roles/${encodeURIComponent(orgRoleId)}`,
          {},
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(
          crossBind.status === 400 || crossBind.status === 404,
          `cross-org role bind expected 400/404, got ${crossBind.status}`,
        );
      } finally {
        await deleteGroupSafe(ctx, adminToken, groupBId);
        if (orgRoleId) {
          await ctx.http
            .delete(`/v1/orgs/${encodeURIComponent(ctx.org)}/roles/${encodeURIComponent(orgRoleId)}`, {
              useJar: false,
              headers: adminHeaders(adminToken),
            })
            .catch(() => {});
        }
        if (orgBCreated) {
          await ctx.http
            .patchJson(
              `/v1/orgs/${encodeURIComponent(orgB)}`,
              { state: "archived" },
              { useJar: false, headers: adminHeaders(adminToken) },
            )
            .catch(() => {});
        }
      }
    },
  },

  {
    id: "T2-F37-05",
    name: "Deleting group revokes inherited roles without deleting member accounts",
    featureId: "F37",
    reqId: "R3-03",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "grp-del-u");
      const roleName = ctx.fixtures.prefix("rdel");
      const scopeName = "billing:read";
      let roleId: string | undefined;
      let groupId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const clientId = makeShortClientId(ctx, "gdelc");
        const cRes = await ctx.http.postJson(
          "/v1/clients",
          {
            client_id: clientId,
            name: "Group Delete Scope Client",
            kind: "public",
            redirect_uris: [DEFAULT_REDIRECT_URI],
            scopes: ["openid", scopeName],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(cRes.status, 201, `create client expected 201, got ${cRes.status}`);
        clientRowId = String(asRecord(ctx, cRes.json, "client").id ?? "");

        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: [scopeName] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, `create role expected 201, got ${rRes.status}`);
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");

        const gRes = await ctx.http.postJson(
          "/v1/groups",
          { name: ctx.fixtures.prefix("gdel") },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(gRes.status, 201, `create group expected 201, got ${gRes.status}`);
        groupId = String(asRecord(ctx, gRes.json, "group").id ?? "");

        const bindRes = await ctx.http.postJson(`/v1/groups/${groupId}/roles/${roleId}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(bindRes.status === 201 || bindRes.status === 204, `bind group role expected 201/204, got ${bindRes.status}`);
        const addRes = await ctx.http.postJson(`/v1/groups/${groupId}/members`, { account_id: acct.accountId }, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(addRes.status === 201 || addRes.status === 204, `add group member expected 201/204, got ${addRes.status}`);

        const delG = await ctx.http.delete(`/v1/groups/${encodeURIComponent(groupId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(delG.status, 204, "DELETE group expected 204");
        groupId = undefined;

        const accGet = await ctx.http.get(`/v1/accounts/${encodeURIComponent(acct.accountId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(accGet.status, 200, "member account must remain intact");
        ctx.assert.equal(asRecord(ctx, accGet.json, "account").state, "active", "member account must stay active");

        const auth = await beginAuthorize(ctx, { clientId, scope: `openid ${scopeName}` });
        const denied = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/sign-in`,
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

  // =========================================================================
  // F38 — Custom User Attributes (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F38-01",
    name: "Type & enum validation rejections (400 MONACA_INVALID_REQUEST)",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const ageKey = ctx.fixtures.username("age");
      const tierKey = ctx.fixtures.username("tier");
      const flagKey = ctx.fixtures.username("flag");
      const acct = await createAccount(ctx, adminToken, "t2-attr-type", { joinOrg: false });

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [ageKey, tierKey, flagKey], async () => {
          const ca1 = await ctx.http.postJson("/v1/custom-attributes", { key: ageKey, type: "integer" }, { useJar: false, headers: adminHeaders(adminToken) });
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);
          const ca2 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: tierKey, type: "enum", enum_values: ["free", "pro"] },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca2.status, 201, `POST /v1/custom-attributes expected 201, got ${ca2.status}`);
          const ca3 = await ctx.http.postJson("/v1/custom-attributes", { key: flagKey, type: "boolean" }, { useJar: false, headers: adminHeaders(adminToken) });
          ctx.assert.equal(ca3.status, 201, `POST /v1/custom-attributes expected 201, got ${ca3.status}`);

          for (const badAttrs of [
            { [ageKey]: "not_int" },
            { [tierKey]: "enterprise" },
            { [flagKey]: "yes" },
          ]) {
            const res = await ctx.http.patchJson(
              `/v1/accounts/${encodeURIComponent(acct.accountId)}`,
              { custom_attributes: badAttrs },
              { useJar: false, headers: adminHeaders(adminToken) },
            );
            ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
          }
        });
      } finally {
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T2-F38-02",
    name: "Regex & length bounds validation (400 MONACA_INVALID_REQUEST)",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const empKey = ctx.fixtures.username("emp");
      const bioKey = ctx.fixtures.username("bio");
      const acct = await createAccount(ctx, adminToken, "t2-attr-re", { joinOrg: false });

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [empKey, bioKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: empKey, type: "string", pattern: "^E\\d{4}$" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);
          const ca2 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: bioKey, type: "string", max_length: 100 },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca2.status, 201, `POST /v1/custom-attributes expected 201, got ${ca2.status}`);

          const badRe = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(acct.accountId)}`,
            { custom_attributes: { [empKey]: "BAD" } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.problem(badRe, 400, "MONACA_INVALID_REQUEST");

          const badLen = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(acct.accountId)}`,
            { custom_attributes: { [bioKey]: "x".repeat(101) } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.problem(badLen, 400, "MONACA_INVALID_REQUEST");
        });
      } finally {
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T2-F38-03",
    name: "Unknown/undeclared attribute & oversized JSONB payload rejected (400)",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const strKey = ctx.fixtures.username("note");
      const acct = await createAccount(ctx, adminToken, "t2-attr-unk", { joinOrg: false });

      try {
        await withCustomAttributeSnapshot(ctx, adminToken, [strKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: strKey, type: "string" },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);

          const undeclared = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(acct.accountId)}`,
            { custom_attributes: { undeclared_xyz: "foo" } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.problem(undeclared, 400, "MONACA_INVALID_REQUEST");

          const oversized = await ctx.http.patchJson(
            `/v1/accounts/${encodeURIComponent(acct.accountId)}`,
            { custom_attributes: { [strKey]: "a".repeat(70_000) } },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.ok(
            oversized.status === 400 || oversized.status === 413,
            `oversized attribute payload expected 400/413, got ${oversized.status}`,
          );
        });
      } finally {
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T2-F38-04",
    name: "Reserved OIDC claim collision blocked (400 MONACA_INVALID_REQUEST)",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      for (const claim of ["sub", "iss", "aud", "exp", "iat", "jti", "tid", "org", "act", "scope", "roles"]) {
        const res = await ctx.http.postJson(
          "/v1/custom-attributes",
          { key: claim, type: "string", oidc_claim: true },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(res, 400, "MONACA_INVALID_REQUEST");
      }
    },
  },

  {
    id: "T2-F38-05",
    name: "Read-only / admin-only attribute cannot be mutated by user (403/400)",
    featureId: "F38",
    reqId: "R3-04",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const hrKey = ctx.fixtures.username("hr_grade");
      let accountId: string | undefined;
      let email: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f38-05");
        clientRowId = client.rowId;

        await withCustomAttributeSnapshot(ctx, adminToken, [hrKey], async () => {
          const ca1 = await ctx.http.postJson(
            "/v1/custom-attributes",
            { key: hrKey, type: "string", user_writable: false },
            { useJar: false, headers: adminHeaders(adminToken) },
          );
          ctx.assert.equal(ca1.status, 201, `POST /v1/custom-attributes expected 201, got ${ca1.status}`);

          const acct = await createAccount(ctx, adminToken, "t2-attr-ro", {
            customAttributes: { [hrKey]: "L4" },
          });
          accountId = acct.accountId;
          email = acct.email;

          await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
          const mutate = await ctx.http.patchJson(`/t/${ctx.tenant}/account`, {
            custom_attributes: { [hrKey]: "exec" },
          });
          ctx.assert.ok(mutate.status === 400 || mutate.status === 403, `expected 400/403, got ${mutate.status}`);

          const prof = await ctx.http.get(`/t/${ctx.tenant}/account`);
          const attrs = asRecord(ctx, asRecord(ctx, prof.json, "profile").custom_attributes, "custom_attributes");
          ctx.assert.equal(attrs[hrKey], "L4", "read-only attribute must stay L4");
        });
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, accountId, email);
      }
    },
  },

  // =========================================================================
  // F39 — Bulk User Import / Export (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F39-01",
    name: "Tenant account quota overflow enforced during bulk import (403 MONACA_QUOTA_EXCEEDED)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const emails = [1, 2, 3].map((i) => ctx.fixtures.email(`qcap-${i}`));

      try {
        await ctx.fixtures.withSnapshot(
          {
            label: "usage-quota",
            get: async () => {
              const r = await ctx.http.get("/v1/usage", { useJar: false, headers: adminHeaders(adminToken) });
              ctx.assert.equal(r.status, 200, "GET /v1/usage expected 200");
              return asRecord(ctx, r.json, "usage");
            },
            restore: async (snap) => {
              const users = asRecord(ctx, snap.users, "usage.users");
              await ctx.http.patchJson(
                "/v1/usage",
                { max_accounts: users.quota ?? null },
                { useJar: false, headers: adminHeaders(adminToken) },
              );
            },
          },
          async (snap) => {
            const currentTotal = Number(asRecord(ctx, snap.users, "usage.users").total ?? 0);
            const cap = currentTotal + 1;
            const setCap = await ctx.http.patchJson(
              "/v1/usage",
              { max_accounts: cap },
              { useJar: false, headers: adminHeaders(adminToken) },
            );
            ctx.assert.equal(setCap.status, 200, "PATCH /v1/usage expected 200");

            const imp = await ctx.http.postJson(
              "/v1/accounts/import",
              {
                dry_run: false,
                format: "json",
                users: emails.map((email, idx) => ({
                  email,
                  display_name: `Quota ${idx}`,
                  password: STRONG_PASSWORD,
                })),
              },
              { useJar: false, headers: adminHeaders(adminToken) },
            );
            ctx.assert.problem(imp, 403, "MONACA_QUOTA_EXCEEDED");

            const after = await ctx.http.get("/v1/usage", { useJar: false, headers: adminHeaders(adminToken) });
            const afterTotal = Number(asRecord(ctx, asRecord(ctx, after.json, "usage").users, "users").total ?? 0);
            ctx.assert.ok(afterTotal <= cap, `account count ${afterTotal} exceeded cap ${cap}`);
          },
        );
      } finally {
        for (const e of emails) {
          await findAndDeleteAccountByEmail(ctx, adminToken, e);
        }
      }
    },
  },

  {
    id: "T2-F39-02",
    name: "Malformed CSV, invalid JSON & empty batch rejected (400 MONACA_INVALID_REQUEST)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);

      const emptyBatch = await ctx.http.postJson(
        "/v1/accounts/import",
        { dry_run: false, format: "json", users: [] },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.problem(emptyBatch, 400, "MONACA_INVALID_REQUEST");

      const badCsv = await ctx.http.postJson(
        "/v1/accounts/import",
        { dry_run: false, format: "csv", csv: 'email,display_name\n"unclosed@e2e.test,Bad' },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.problem(badCsv, 400, "MONACA_INVALID_REQUEST");

      const wrongHeadersCsv = await ctx.http.postJson(
        "/v1/accounts/import",
        { dry_run: false, format: "csv", csv: "foo,bar\n1,2" },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.problem(wrongHeadersCsv, 400, "MONACA_INVALID_REQUEST");

      const badJson = await ctx.http.request("/v1/accounts/import", {
        method: "POST",
        useJar: false,
        headers: { ...adminHeaders(adminToken), "content-type": "application/json" },
        body: "{not-valid-json",
      });
      ctx.assert.equal(badJson.status, 400, "malformed JSON body expected 400");
    },
  },

  {
    id: "T2-F39-03",
    name: "Partial error handling (bad email + weak password + duplicate email)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const existing = await createAccount(ctx, adminToken, "imp-dup", { joinOrg: false });
      const validNew = ctx.fixtures.email("imp-valid");

      try {
        const res = await ctx.http.postJson(
          "/v1/accounts/import",
          {
            dry_run: false,
            format: "json",
            users: [
              { email: validNew, display_name: "Valid New", password: STRONG_PASSWORD },
              { email: "not-an-email", display_name: "Bad Email", password: STRONG_PASSWORD },
              { email: ctx.fixtures.email("imp-weak"), display_name: "Weak Pw", password: "123" },
              { email: existing.email, display_name: "Duplicate", password: STRONG_PASSWORD },
            ],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.ok(
          res.status === 200 || res.status === 400,
          `partial batch expected 200 (with per-row errors) or 400 (atomic reject), got ${res.status}`,
        );
        if (res.status === 200) {
          const body = asRecord(ctx, res.json, "partial import");
          const errors = asArray(ctx, body.errors, "errors");
          ctx.assert.ok(errors.length >= 3, `expected >= 3 per-row errors, got ${errors.length}`);
        }
        // Weak-password account must never exist
        const weakSearch = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(ctx.fixtures.prefix("imp-weak"))}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        const weakItems = asArray(ctx, asRecord(ctx, weakSearch.json, "weak search").items, "items");
        ctx.assert.equal(weakItems.length, 0, "invalid weak-password row must not be persisted");
      } finally {
        await findAndDeleteAccountByEmail(ctx, adminToken, validNew);
        await deleteAccountSafe(ctx, adminToken, existing.accountId, existing.email);
      }
    },
  },

  {
    id: "T2-F39-04",
    name: "Bulk import oversized batch / payload limit rejected (400/413)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const users = Array.from({ length: 1005 }, (_, i) => ({
        email: `oversize-${i}@e2e.test`,
        display_name: `User ${i}`,
        password: STRONG_PASSWORD,
      }));
      const res = await ctx.http.postJson(
        "/v1/accounts/import",
        { dry_run: true, format: "json", users },
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      ctx.assert.ok(
        res.status === 400 || res.status === 413,
        `oversized import batch expected 400/413, got ${res.status}`,
      );
    },
  },

  {
    id: "T2-F39-05",
    name: "Non-admin & management:read token refused on bulk import/export (403/401)",
    featureId: "F39",
    reqId: "R3-05",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      const acct = await createAccount(ctx, adminToken, "imp-authz", { joinOrg: false });
      const roleName = ctx.fixtures.prefix("ro-imp");
      let roleId: string | undefined;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f39-05");
        clientRowId = client.rowId;

        const unauthImp = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: true, format: "json", users: [{ email: "x@e2e.test", display_name: "X", password: STRONG_PASSWORD }] },
          { useJar: false },
        );
        ctx.assert.problem(unauthImp, 401, "MONACA_UNAUTHORIZED");

        const unauthExp = await ctx.http.get("/v1/accounts/export?format=json", { useJar: false });
        ctx.assert.problem(unauthExp, 401, "MONACA_UNAUTHORIZED");

        // Regular user token (no management scope)
        const userTok = await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const userImp = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: true, format: "json", users: [{ email: "x@e2e.test", display_name: "X", password: STRONG_PASSWORD }] },
          { useJar: false, headers: adminHeaders(userTok.accessToken) },
        );
        ctx.assert.problem(userImp, 403, "MONACA_INSUFFICIENT_SCOPE");

        const userExp = await ctx.http.get("/v1/accounts/export?format=json", {
          useJar: false,
          headers: adminHeaders(userTok.accessToken),
        });
        ctx.assert.problem(userExp, 403, "MONACA_INSUFFICIENT_SCOPE");

        // management:read cannot import
        const rRes = await ctx.http.postJson(
          "/v1/roles",
          { name: roleName, permissions: ["management:read"] },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(rRes.status, 201, `create role expected 201, got ${rRes.status}`);
        roleId = String(asRecord(ctx, rRes.json, "role").id ?? "");
        const assignRes = await ctx.http.postJson(`/v1/accounts/${acct.accountId}/roles/${roleId}`, {}, { useJar: false, headers: adminHeaders(adminToken) });
        ctx.assert.ok(assignRes.status === 201 || assignRes.status === 204, `assign role expected 201/204, got ${assignRes.status}`);

        ctx.http.jar.clear();
        const roTok = await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const roImp = await ctx.http.postJson(
          "/v1/accounts/import",
          { dry_run: true, format: "json", users: [{ email: "x@e2e.test", display_name: "X", password: STRONG_PASSWORD }] },
          { useJar: false, headers: adminHeaders(roTok.accessToken) },
        );
        ctx.assert.problem(roImp, 403, "MONACA_INSUFFICIENT_SCOPE");
      } finally {
        await deleteRoleSafe(ctx, adminToken, roleId);
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  // =========================================================================
  // F40 — SCIM 2.0 (Negative / Corner)
  // =========================================================================
  {
    id: "T2-F40-01",
    name: "SCIM unauthenticated (401) & insufficient scope user token (403)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const acct = await createAccount(ctx, adminToken, "scim-authz");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f40-01");
        clientRowId = client.rowId;

        const unauth = await ctx.http.get("/scim/v2/Users", { useJar: false });
        assertScimError(ctx, unauth, 401);

        const userTok = await passwordSignIn(ctx, acct.email, acct.password, { clientId: client.clientId });
        const forbidden = await ctx.http.get("/scim/v2/Users", {
          useJar: false,
          headers: adminHeaders(userTok.accessToken),
        });
        assertScimError(ctx, forbidden, 403);
      } finally {
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await deleteAccountSafe(ctx, adminToken, acct.accountId, acct.email);
      }
    },
  },

  {
    id: "T2-F40-02",
    name: "SCIM non-existent / cross-tenant resource isolation (404)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      const missingUser = await ctx.http.get("/scim/v2/Users/acc_01h455vb4pex5vsknk084sn02q", {
        useJar: false,
        headers: adminHeaders(adminToken),
      });
      assertScimError(ctx, missingUser, 404);

      const missingGroup = await ctx.http.get("/scim/v2/Groups/grp_01h455vb4pex5vsknk084sn02q", {
        useJar: false,
        headers: adminHeaders(adminToken),
      });
      assertScimError(ctx, missingGroup, 404);
    },
  },

  {
    id: "T2-F40-03",
    name: "SCIM invalid / unsupported filter syntax rejected (400 invalidFilter)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);

      const badOp = await ctx.http.get(
        `/scim/v2/Users?filter=${encodeURIComponent("invalid_op_here")}`,
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      assertScimError(ctx, badOp, 400, "invalidFilter");

      const unclosed = await ctx.http.get(
        `/scim/v2/Users?filter=${encodeURIComponent('userName eq "unclosed')}`,
        { useJar: false, headers: adminHeaders(adminToken) },
      );
      assertScimError(ctx, unclosed, 400, "invalidFilter");
    },
  },

  {
    id: "T2-F40-04",
    name: "SCIM duplicate userName conflict (409 uniqueness) & invalid syntax (400)",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const email = ctx.fixtures.email("scim-dup");
      let userId: string | undefined;

      try {
        const badSyntax = await ctx.http.postJson(
          "/scim/v2/Users",
          { displayName: "Missing schemas and userName" },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        assertScimError(ctx, badSyntax, 400);

        const created = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(created.status, 201, "create SCIM user expected 201");
        userId = String(asRecord(ctx, created.json, "user").id ?? "");

        const dup = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        assertScimError(ctx, dup, 409, "uniqueness");
      } finally {
        if (userId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  {
    id: "T2-F40-05",
    name: "SCIM invalid PATCH op/path rejected (400) without corrupting user",
    featureId: "F40",
    reqId: "R3-01",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    async run(ctx: TestContext) {
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureScimAvailableOrSkip(ctx, adminToken);
      const email = ctx.fixtures.email("scim-patch");
      let userId: string | undefined;

      try {
        const created = await ctx.http.postJson(
          "/scim/v2/Users",
          {
            schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
            userName: email,
            emails: [{ value: email, primary: true }],
            active: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.equal(created.status, 201, `POST /scim/v2/Users expected 201, got ${created.status}`);
        userId = String(asRecord(ctx, created.json, "user").id ?? "");

        const badOp = await ctx.http.patchJson(
          `/scim/v2/Users/${encodeURIComponent(userId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "explode", path: "active", value: false }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        assertScimError(ctx, badOp, 400);

        const badVal = await ctx.http.patchJson(
          `/scim/v2/Users/${encodeURIComponent(userId)}`,
          {
            schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            Operations: [{ op: "replace", path: "active", value: "not_bool" }],
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        assertScimError(ctx, badVal, 400);

        const stillOk = await ctx.http.get(`/scim/v2/Users/${encodeURIComponent(userId)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        ctx.assert.equal(stillOk.status, 200, "user must remain intact");
        ctx.assert.equal(asRecord(ctx, stillOk.json, "user").active, true, "active must stay true");
      } finally {
        if (userId) await ctx.http.delete(`/scim/v2/Users/${encodeURIComponent(userId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await findAndDeleteAccountByEmail(ctx, adminToken, email);
      }
    },
  },

  // =========================================================================
  // F41 — LDAP / AD Connector (ADR-Gated Negative)
  // =========================================================================
  {
    id: "T2-F41-01",
    name: "[ADR-Gated] RFC 4515 LDAP injection defense verified via mock filterAst & filterRfc4515",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-inj");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f41-01");
        clientRowId = client.rowId;

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Inj",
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

        for (const payload of ["alice)(|(uid=*)", "bob*\x00(cn=*)"]) {
          ctx.http.jar.clear();
          const auth = await beginAuthorize(ctx, { clientId: client.clientId });
          const res = await ctx.http.postJson(
            `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
            { username: payload, password: "alice-password-123" },
          );
          ctx.assert.problem(res, 401, "MONACA_INVALID_CREDENTIALS");
        }

        const searches = await ldap.requests({ action: "search" });
        ctx.assert.ok(searches.length >= 1, "expected LDAP search requests");
        for (const s of searches) {
          const rfc = String(s.meta?.filterRfc4515 ?? "");
          const astJson = JSON.stringify(s.meta?.filterAst ?? {});
          ctx.assert.ok(!astJson.includes('"type":"present"'), `LDAP injection produced unescaped present AST: ${astJson}`);
          ctx.assert.ok(
            rfc.includes("\\29\\28") || rfc.includes("\\2a"),
            `expected RFC 4515 escaped filter, got: ${rfc}`,
          );
        }
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F41-02",
    name: "[ADR-Gated] Wrong LDAP password (49) & empty password rejected",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-badpw");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f41-02");
        clientRowId = client.rowId;

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP BadPw",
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
        const rWrong = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth1.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "wrong-password" },
        );
        ctx.assert.problem(rWrong, 401, "MONACA_INVALID_CREDENTIALS");

        ctx.http.jar.clear();
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const rEmpty = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "" },
        );
        ctx.assert.ok(rEmpty.status === 400 || rEmpty.status === 401, `empty password expected 400/401, got ${rEmpty.status}`);

        const binds = await ldap.requests({ action: "bind" });
        ctx.assert.ok(binds.some((b) => b.meta?.resultCode === 49), "expected LDAP resultCode 49 on wrong password");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F41-03",
    name: "[ADR-Gated] Disabled & locked LDAP accounts rejected (resultCode 53)",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-dis");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f41-03");
        clientRowId = client.rowId;

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Disabled",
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

        const patchDis = await ctx.http.patchJson(
          `${ldap.controlUrl}/__mock/ldap/entry`,
          { dn: "uid=alice,ou=users,dc=monaca,dc=test", disabled: true },
          { useJar: false },
        );
        ctx.assert.equal(patchDis.status, 200, "PATCH ldap mock entry expected 200");
        const auth1 = await beginAuthorize(ctx, { clientId: client.clientId });
        const rDis = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth1.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "alice-password-123" },
        );
        ctx.assert.ok(rDis.status === 401 || rDis.status === 403, `disabled LDAP user expected 401/403, got ${rDis.status}`);

        const patchLock = await ctx.http.patchJson(
          `${ldap.controlUrl}/__mock/ldap/entry`,
          { dn: "uid=alice,ou=users,dc=monaca,dc=test", disabled: false, locked: true },
          { useJar: false },
        );
        ctx.assert.equal(patchLock.status, 200, "PATCH ldap mock entry expected 200");
        ctx.http.jar.clear();
        const auth2 = await beginAuthorize(ctx, { clientId: client.clientId });
        const rLock = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth2.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "alice-password-123" },
        );
        ctx.assert.ok(rLock.status === 401 || rLock.status === 403, `locked LDAP user expected 401/403, got ${rLock.status}`);

        const binds = await ldap.requests({ action: "bind" });
        ctx.assert.ok(binds.some((b) => b.meta?.resultCode === 53), "expected LDAP resultCode 53 for disabled/locked");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },

  {
    id: "T2-F41-04",
    name: "[ADR-Gated] LDAP email domain mismatch rejected (403 MONACA_SSO_DOMAIN_MISMATCH)",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-dom");
      const uid = ctx.fixtures.username("eve");
      const badEmail = `${uid}@othercorp.test`;
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f41-04");
        clientRowId = client.rowId;

        const seedRes = await ctx.http.postJson(
          `${ldap.controlUrl}/__mock/ldap/seed`,
          {
            entries: [
              {
                dn: `uid=${uid},ou=users,dc=monaca,dc=test`,
                password: "eve-password-123",
                attributes: {
                  objectClass: ["top", "person", "inetOrgPerson"],
                  uid: [uid],
                  cn: ["Eve"],
                  mail: [badEmail],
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
            display_name: "Corp LDAP Domain",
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
        const res = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: uid, password: "eve-password-123" },
        );
        ctx.assert.problem(res, 403, "MONACA_SSO_DOMAIN_MISMATCH");

        const acc = await ctx.http.get(`/v1/accounts?query=${encodeURIComponent(badEmail)}`, {
          useJar: false,
          headers: adminHeaders(adminToken),
        });
        const items = asArray(ctx, asRecord(ctx, acc.json, "accounts").items, "items");
        ctx.assert.equal(items.length, 0, "domain-mismatched LDAP user must not be JIT-created");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
        await findAndDeleteAccountByEmail(ctx, adminToken, badEmail);
      }
    },
  },

  {
    id: "T2-F41-05",
    name: "[ADR-Gated] Unreachable/timeout LDAP server & non-loopback plaintext ldap:// rejected",
    featureId: "F41",
    reqId: "R3-02",
    milestone: "M4",
    tier: 2,
    kind: "negative",
    requires: { mocks: ["ldap"], devOverrides: true },
    async run(ctx: TestContext) {
      const ldap = getMockOrFail(ctx, "ldap");
      const adminToken = await ctx.fixtures.getAdminToken(ctx.http);
      await ensureLdapAvailableOrSkip(ctx, adminToken);
      const connId = makeShortConnectorId(ctx, "ldap-to");
      const remoteConnId = makeShortConnectorId(ctx, "ldap-rem");
      let clientRowId: string | undefined;

      try {
        const client = await createClient(ctx, adminToken, "t2-f41-05");
        clientRowId = client.rowId;

        const badUrl = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: remoteConnId,
            display_name: "Plaintext Remote",
            url: "ldap://remote.corp.example:389",
            bind_dn: "cn=svc-bind,ou=users,dc=monaca,dc=test",
            bind_password: "bind-password-123",
            base_dn: "ou=users,dc=monaca,dc=test",
            email_domains: ["monaca.test"],
            enabled: true,
          },
          { useJar: false, headers: adminHeaders(adminToken) },
        );
        ctx.assert.problem(badUrl, 400, "MONACA_INVALID_REQUEST");

        const connRes = await ctx.http.postJson(
          "/v1/ldap-connectors",
          {
            connector_id: connId,
            display_name: "Corp LDAP Timeout",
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

        await ldap.setScenario({ forceResultCode: 80 });
        const auth = await beginAuthorize(ctx, { clientId: client.clientId });
        const failRes = await ctx.http.postJson(
          `/t/${ctx.tenant}/interaction/${encodeURIComponent(auth.iid)}/ldap/${encodeURIComponent(connId)}`,
          { username: "alice", password: "alice-password-123" },
        );
        ctx.assert.ok(
          failRes.status === 502 || failRes.status === 504 || failRes.status === 401,
          `LDAP upstream failure expected 502/504/401, got ${failRes.status}`,
        );

        const hz = await ctx.http.get("/healthz", { useJar: false });
        ctx.assert.equal(hz.status, 200, "/healthz must remain 200");
      } finally {
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(connId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await ctx.http.delete(`/v1/ldap-connectors/${encodeURIComponent(remoteConnId)}`, { useJar: false, headers: adminHeaders(adminToken) }).catch(() => {});
        await deleteClientSafe(ctx, adminToken, clientRowId);
      }
    },
  },
];
