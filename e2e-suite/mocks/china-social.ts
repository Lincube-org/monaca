import {
  DEFAULT_MOCK_PORTS,
  filterRequests,
  headersToRecord,
  jsonResponse,
  queryToRecord,
  type MockHandle,
  type MockRequestRecord,
  type MockStartOptions,
} from "./types.ts";

export type ChinaSocialProvider = "wechat_qr" | "wechat_mp" | "feishu" | "wecom" | "dingtalk";
export type ChinaSocialMode =
  | "ok"
  | "provider_deny"
  | "invalid_code"
  | "expired_token"
  | "bad_secret"
  | "http_500"
  | "timeout";

export interface SocialUserFixture {
  provider: ChinaSocialProvider;
  subject?: string;
  openid?: string;
  unionid?: string;
  userid?: string;
  email?: string;
  email_verified?: boolean;
  phone?: string;
  name?: string;
  avatar?: string;
  scope?: string;
  external?: boolean;
  corpId?: string;
}

interface SeedInput extends Partial<SocialUserFixture> {
  code?: string;
  clientId?: string;
  clientSecret?: string;
  autoApprove?: boolean;
}

interface CodeRecord {
  code: string;
  provider: ChinaSocialProvider;
  clientId: string;
  redirectUri?: string;
  scope: string;
  expiresAt: number;
  fixture: SocialUserFixture;
}

interface TokenRecord {
  accessToken: string;
  refreshToken: string;
  provider: ChinaSocialProvider;
  openid: string;
  scope: string;
  expiresAt: number;
  expired: boolean;
  fixture: SocialUserFixture;
  kind: "user" | "corp" | "app";
  userTicket?: string;
}

interface ScenarioConfig {
  mode: ChinaSocialMode;
  provider?: ChinaSocialProvider;
  delayMs: number;
  httpErrorStatus: boolean;
  perProviderMode: Partial<Record<ChinaSocialProvider, ChinaSocialMode>>;
  registeredApps: Record<string, { clientId: string; clientSecret: string }>;
  defaultFixture: Partial<SocialUserFixture>;
}

function defaultFixtureFor(provider: ChinaSocialProvider): SocialUserFixture {
  const id = `${provider}_user_001`;
  return {
    provider,
    subject: id,
    openid: `oid_${id}`,
    unionid: `uid_${provider}_001`,
    userid: `usr_${provider}_001`,
    email: `${provider}@mock.monaca.test`,
    email_verified: true,
    phone: "+8613800138000",
    name: `Mock ${provider}`,
    avatar: `https://mock.monaca.test/avatars/${provider}.png`,
    scope: provider === "wechat_mp" ? "snsapi_userinfo" : "snsapi_login",
    external: false,
    corpId: "corp_mock_001",
  };
}

function parseUrlEncoded(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  const params = new URLSearchParams(raw);
  params.forEach((v, k) => {
    out[k] = v;
  });
  return out;
}

async function parseBody(req: Request): Promise<{ raw: string; data: Record<string, unknown> }> {
  const raw = await req.text();
  if (!raw) return { raw: "", data: {} };
  const ct = (req.headers.get("content-type") ?? "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return { raw, data: parsed as Record<string, unknown> };
      }
    } catch {
      return { raw, data: {} };
    }
  }
  if (ct.includes("application/x-www-form-urlencoded")) {
    return { raw, data: parseUrlEncoded(raw) };
  }
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return { raw, data: parsed as Record<string, unknown> };
    }
  } catch {
    if (raw.includes("=")) {
      return { raw, data: parseUrlEncoded(raw) };
    }
  }
  return { raw, data: {} };
}

function asStr(v: unknown): string | undefined {
  return typeof v === "string" ? v : undefined;
}

async function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return;
  await new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function startChinaSocialMock(options: MockStartOptions = {}): Promise<MockHandle> {
  const requestedPort = options.port ?? 0;
  const requestsLog: MockRequestRecord[] = [];
  const codes = new Map<string, CodeRecord>();
  const consumedCodes = new Set<string>();
  const pendingSeededCodes: SeedInput[] = [];
  const tokens = new Map<string, TokenRecord>();

  let scenario: ScenarioConfig = {
    mode: "ok",
    delayMs: 0,
    httpErrorStatus: false,
    perProviderMode: {},
    registeredApps: {},
    defaultFixture: {},
  };

  function effectiveMode(provider?: ChinaSocialProvider): ChinaSocialMode {
    if (provider && scenario.perProviderMode[provider]) {
      return scenario.perProviderMode[provider]!;
    }
    if (scenario.provider && provider && scenario.provider !== provider) {
      return "ok";
    }
    return scenario.mode;
  }

  function buildFixture(provider: ChinaSocialProvider, override?: Partial<SocialUserFixture>): SocialUserFixture {
    const base = defaultFixtureFor(provider);
    const merged: SocialUserFixture = {
      ...base,
      ...(scenario.defaultFixture.provider === undefined || scenario.defaultFixture.provider === provider
        ? scenario.defaultFixture
        : {}),
      ...(override ?? {}),
      provider,
    };
    if (!merged.openid) merged.openid = `oid_${merged.subject ?? provider}`;
    if (!merged.unionid) merged.unionid = `uid_${merged.subject ?? provider}`;
    if (!merged.userid) merged.userid = `usr_${merged.subject ?? provider}`;
    return merged;
  }

  function recordRequest(
    method: string,
    path: string,
    query: Record<string, string>,
    headers: Record<string, string>,
    body: unknown,
    verified: boolean,
    meta?: Record<string, unknown>,
  ): void {
    requestsLog.push({
      id: crypto.randomUUID(),
      receivedAt: new Date().toISOString(),
      method,
      path,
      query,
      headers,
      body,
      verified,
      meta,
    });
  }

  function checkSecret(provider: ChinaSocialProvider, clientId?: string, clientSecret?: string): { ok: boolean; err?: string } {
    if (effectiveMode(provider) === "bad_secret") {
      return { ok: false, err: "bad_secret" };
    }
    const reg = scenario.registeredApps[provider];
    if (reg) {
      if (clientId !== reg.clientId) return { ok: false, err: "invalid_appid" };
      if (clientSecret !== reg.clientSecret) return { ok: false, err: "invalid_secret" };
    }
    return { ok: true };
  }

  async function maybeTimeoutDelay(provider: ChinaSocialProvider, signal?: AbortSignal): Promise<void> {
    if (scenario.delayMs <= 0 && effectiveMode(provider) === "timeout") {
      await sleepWithAbort(5000, signal);
    }
  }

  async function handleAuthorize(
    provider: ChinaSocialProvider,
    url: URL,
    headers: Record<string, string>,
    signal?: AbortSignal,
  ): Promise<Response> {
    const query = queryToRecord(url);
    const redirectUri = query.redirect_uri;
    const state = query.state;
    const clientId = query.appid ?? query.app_id ?? query.client_id ?? "mock_client";
    const scope = query.scope ?? (provider === "wechat_mp" ? "snsapi_userinfo" : "snsapi_login");

    if (!redirectUri || !state) {
      recordRequest("GET", url.pathname, query, headers, null, false, { provider, action: "authorize" });
      return jsonResponse({ errcode: 400, errmsg: "missing redirect_uri or state" }, 400);
    }

    let target: URL;
    try {
      target = new URL(redirectUri);
    } catch {
      recordRequest("GET", url.pathname, query, headers, null, false, { provider, action: "authorize", error: "invalid_redirect_uri" });
      return jsonResponse({ errcode: 400, errmsg: "invalid redirect_uri" }, 400);
    }

    await maybeTimeoutDelay(provider, signal);

    const mode = effectiveMode(provider);
    if (mode === "http_500") {
      recordRequest("GET", url.pathname, query, headers, null, false, { provider, action: "authorize", fault: "http_500" });
      return jsonResponse({ errcode: 500, errmsg: "mock internal error" }, 500);
    }

    if (mode === "provider_deny") {
      recordRequest("GET", url.pathname, query, headers, null, true, { provider, action: "authorize", outcome: "provider_deny" });
      target.searchParams.set("error", "access_denied");
      target.searchParams.set("state", state);
      return new Response(null, { status: 302, headers: { location: target.toString() } });
    }

    // Pop matching pre-seeded fixture if queued
    const seedIdx = pendingSeededCodes.findIndex((s) => !s.provider || s.provider === provider);
    const seeded = seedIdx >= 0 ? pendingSeededCodes.splice(seedIdx, 1)[0] : undefined;
    const code = seeded?.code ?? `code_${provider}_${crypto.randomUUID().slice(0, 8)}`;
    const fixture = buildFixture(provider, seeded);

    codes.set(code, {
      code,
      provider,
      clientId,
      redirectUri,
      scope: seeded?.scope ?? scope,
      expiresAt: Date.now() + 300_000,
      fixture,
    });

    recordRequest("GET", url.pathname, query, headers, null, true, { provider, action: "authorize", code });
    target.searchParams.set("code", code);
    if (provider === "dingtalk") {
      target.searchParams.set("authCode", code);
    }
    target.searchParams.set("state", state);
    return new Response(null, { status: 302, headers: { location: target.toString() } });
  }

  function consumeCode(
    providerHint: ChinaSocialProvider | undefined,
    code: string | undefined,
  ): { ok: true; entry: CodeRecord } | { ok: false; reason: "invalid" | "consumed" | "expired" } {
    if (!code) return { ok: false, reason: "invalid" };
    if (consumedCodes.has(code)) return { ok: false, reason: "consumed" };
    const entry = codes.get(code);
    if (!entry) return { ok: false, reason: "invalid" };
    if (providerHint && entry.provider !== providerHint) {
      // Allow wechat_qr and wechat_mp to share /sns/oauth2/access_token when providerHint is "wechat_qr" fallback
      if (!(providerHint === "wechat_qr" && entry.provider === "wechat_mp")) {
        return { ok: false, reason: "invalid" };
      }
    }
    if (Date.now() > entry.expiresAt) return { ok: false, reason: "expired" };
    codes.delete(code);
    consumedCodes.add(code);
    return { ok: true, entry };
  }

  function mintUserToken(entry: CodeRecord, prefix: string): TokenRecord {
    const mode = effectiveMode(entry.provider);
    const accessToken = `${prefix}at_${crypto.randomUUID()}`;
    const refreshToken = `${prefix}rt_${crypto.randomUUID()}`;
    const rec: TokenRecord = {
      accessToken,
      refreshToken,
      provider: entry.provider,
      openid: entry.fixture.openid ?? entry.fixture.subject ?? "oid_mock",
      scope: entry.scope,
      expiresAt: Date.now() + 7200_000,
      expired: mode === "expired_token",
      fixture: entry.fixture,
      kind: "user",
      userTicket: `ut_${crypto.randomUUID().slice(0, 12)}`,
    };
    tokens.set(accessToken, rec);
    return rec;
  }

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: requestedPort,
    async fetch(req): Promise<Response> {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const headers = headersToRecord(req.headers);
      const query = queryToRecord(url);

      // Control endpoints
      if (method === "GET" && path === "/__mock/health") {
        return jsonResponse({ ok: true, mock: "china-social" });
      }
      if (method === "GET" && path === "/__mock/requests") {
        const limitRaw = url.searchParams.get("limit");
        const limit = limitRaw ? Number(limitRaw) : undefined;
        const filtered = filterRequests(requestsLog, {
          limit: limit && Number.isFinite(limit) ? limit : undefined,
          provider: url.searchParams.get("provider") ?? undefined,
          action: url.searchParams.get("action") ?? undefined,
        });
        return jsonResponse({ items: filtered, total: filtered.length });
      }
      if (method === "POST" && path === "/__mock/reset") {
        requestsLog.length = 0;
        codes.clear();
        consumedCodes.clear();
        pendingSeededCodes.length = 0;
        tokens.clear();
        scenario = {
          mode: "ok",
          delayMs: 0,
          httpErrorStatus: false,
          perProviderMode: {},
          registeredApps: {},
          defaultFixture: {},
        };
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/scenario") {
        const { data } = await parseBody(req);
        if (typeof data.mode === "string") scenario.mode = data.mode as ChinaSocialMode;
        if (typeof data.provider === "string") scenario.provider = data.provider as ChinaSocialProvider;
        if (data.provider === null) scenario.provider = undefined;
        if (typeof data.delayMs === "number") scenario.delayMs = data.delayMs;
        if (typeof data.httpErrorStatus === "boolean") scenario.httpErrorStatus = data.httpErrorStatus;
        if (data.perProviderMode && typeof data.perProviderMode === "object") {
          scenario.perProviderMode = {
            ...scenario.perProviderMode,
            ...(data.perProviderMode as Partial<Record<ChinaSocialProvider, ChinaSocialMode>>),
          };
        }
        if (data.registeredApps && typeof data.registeredApps === "object") {
          scenario.registeredApps = {
            ...scenario.registeredApps,
            ...(data.registeredApps as Record<string, { clientId: string; clientSecret: string }>),
          };
        }
        if (data.fixture && typeof data.fixture === "object") {
          scenario.defaultFixture = data.fixture as Partial<SocialUserFixture>;
        }
        return jsonResponse({ ok: true });
      }
      if (method === "POST" && path === "/__mock/social/seed") {
        const { data } = await parseBody(req);
        const seed = data as SeedInput;
        const provider = (seed.provider ?? "wechat_qr") as ChinaSocialProvider;
        const fixture = buildFixture(provider, seed);
        if (seed.code) {
          consumedCodes.delete(seed.code);
          codes.set(seed.code, {
            code: seed.code,
            provider,
            clientId: seed.clientId ?? "mock_client",
            scope: seed.scope ?? (provider === "wechat_mp" ? "snsapi_userinfo" : "snsapi_login"),
            expiresAt: Date.now() + 300_000,
            fixture,
          });
        } else {
          pendingSeededCodes.push({ ...seed, provider });
        }
        return jsonResponse({ ok: true, provider, code: seed.code ?? null, fixture });
      }

      if (scenario.delayMs > 0) {
        await sleepWithAbort(scenario.delayMs, req.signal);
      }

      // Authorize routes
      if (method === "GET" && (path === "/connect/qrconnect" || path === "/wechat_qr/authorize")) {
        return handleAuthorize("wechat_qr", url, headers, req.signal);
      }
      if (method === "GET" && (path === "/connect/oauth2/authorize" || path === "/wechat_mp/authorize")) {
        return handleAuthorize("wechat_mp", url, headers, req.signal);
      }
      if (method === "GET" && (path === "/open-apis/authen/v1/authorize" || path === "/feishu/authorize")) {
        return handleAuthorize("feishu", url, headers, req.signal);
      }
      if (method === "GET" && (path === "/wwopen/sso/qrConnect" || path === "/wecom/authorize")) {
        return handleAuthorize("wecom", url, headers, req.signal);
      }
      if (method === "GET" && (path === "/oauth2/auth" || path === "/dingtalk/authorize")) {
        return handleAuthorize("dingtalk", url, headers, req.signal);
      }

      // WeChat QR & MP Token
      if (
        (method === "GET" || method === "POST") &&
        (path === "/sns/oauth2/access_token" || path === "/wechat_qr/token" || path === "/wechat_mp/token")
      ) {
        const { data } = method === "POST" ? await parseBody(req) : { data: {} };
        const params = { ...query, ...(data as Record<string, string>) };
        const code = asStr(params.code);
        const appid = asStr(params.appid) ?? asStr(params.client_id);
        const secret = asStr(params.secret) ?? asStr(params.client_secret);

        const inferredProvider: ChinaSocialProvider =
          path === "/wechat_mp/token"
            ? "wechat_mp"
            : path === "/wechat_qr/token"
              ? "wechat_qr"
              : (code && codes.get(code)?.provider === "wechat_mp" ? "wechat_mp" : "wechat_qr");

        await maybeTimeoutDelay(inferredProvider, req.signal);
        const mode = effectiveMode(inferredProvider);
        const errStatus = scenario.httpErrorStatus ? 400 : 200;
        if (mode === "http_500") {
          recordRequest(method, path, query, headers, params, false, { provider: inferredProvider, action: "token" });
          return jsonResponse({ errcode: 500, errmsg: "internal error" }, 500);
        }
        const sec = checkSecret(inferredProvider, appid, secret);
        if (!sec.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: inferredProvider, action: "token", error: sec.err });
          if (sec.err === "invalid_appid") {
            return jsonResponse({ errcode: 40013, errmsg: "invalid appid" }, errStatus);
          }
          return jsonResponse({ errcode: 40125, errmsg: "invalid appsecret" }, errStatus);
        }
        if (mode === "invalid_code") {
          recordRequest(method, path, query, headers, params, false, { provider: inferredProvider, action: "token", error: "invalid_code" });
          return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, errStatus);
        }

        const consumed = consumeCode(inferredProvider, code);
        if (!consumed.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: inferredProvider, action: "token", error: consumed.reason });
          return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, errStatus);
        }
        const tok = mintUserToken(consumed.entry, "wx_");
        recordRequest(method, path, query, headers, params, true, { provider: consumed.entry.provider, action: "token" });
        const payload: Record<string, unknown> = {
          access_token: tok.accessToken,
          expires_in: 7200,
          refresh_token: tok.refreshToken,
          openid: tok.openid,
          scope: tok.scope,
        };
        if (consumed.entry.provider === "wechat_qr" || consumed.entry.scope !== "snsapi_base") {
          payload.unionid = consumed.entry.fixture.unionid;
        }
        return jsonResponse(payload, 200);
      }

      // WeChat QR & MP UserInfo
      if (
        method === "GET" &&
        (path === "/sns/userinfo" || path === "/wechat_qr/userinfo" || path === "/wechat_mp/userinfo")
      ) {
        const providerHint: ChinaSocialProvider = path === "/wechat_mp/userinfo" ? "wechat_mp" : "wechat_qr";
        await maybeTimeoutDelay(providerHint, req.signal);
        const mode = effectiveMode(providerHint);
        if (mode === "http_500") {
          return jsonResponse({ errcode: 500, errmsg: "internal error" }, 500);
        }
        const accessToken = query.access_token ?? headers.authorization?.replace(/^Bearer\s+/i, "");
        const openid = query.openid;
        const rec = accessToken ? tokens.get(accessToken) : undefined;
        if (!rec || rec.expired || Date.now() > rec.expiresAt) {
          recordRequest(method, path, query, headers, null, false, { provider: rec?.provider ?? providerHint, action: "userinfo", error: "invalid_token" });
          return jsonResponse({ errcode: 40001, errmsg: "invalid credential, access_token is invalid or not latest" }, scenario.httpErrorStatus ? 401 : 200);
        }
        if (openid && openid !== rec.openid) {
          recordRequest(method, path, query, headers, null, false, { provider: rec.provider, action: "userinfo", error: "invalid_openid" });
          return jsonResponse({ errcode: 40003, errmsg: "invalid openid" }, scenario.httpErrorStatus ? 400 : 200);
        }
        if (rec.provider === "wechat_mp" && rec.scope === "snsapi_base") {
          recordRequest(method, path, query, headers, null, false, { provider: rec.provider, action: "userinfo", error: "api_unauthorized" });
          return jsonResponse({ errcode: 48001, errmsg: "api unauthorized" }, scenario.httpErrorStatus ? 403 : 200);
        }
        recordRequest(method, path, query, headers, null, true, { provider: rec.provider, action: "userinfo" });
        return jsonResponse({
          openid: rec.openid,
          nickname: rec.fixture.name,
          sex: 1,
          province: "Guangdong",
          city: "Shenzhen",
          country: "CN",
          headimgurl: rec.fixture.avatar,
          privilege: [],
          unionid: rec.fixture.unionid,
        });
      }

      // Feishu App Access Token
      if (method === "POST" && path === "/open-apis/auth/v3/app_access_token/internal") {
        await maybeTimeoutDelay("feishu", req.signal);
        const { data } = await parseBody(req);
        const sec = checkSecret("feishu", asStr(data.app_id), asStr(data.app_secret));
        if (!sec.ok) {
          recordRequest(method, path, query, headers, data, false, { provider: "feishu", action: "app_token" });
          return jsonResponse({ code: 10003, msg: "invalid app_id or app_secret" }, 401);
        }
        const appTok = `t-${crypto.randomUUID()}`;
        tokens.set(appTok, {
          accessToken: appTok,
          refreshToken: "",
          provider: "feishu",
          openid: "",
          scope: "",
          expiresAt: Date.now() + 7200_000,
          expired: false,
          fixture: buildFixture("feishu"),
          kind: "app",
        });
        recordRequest(method, path, query, headers, data, true, { provider: "feishu", action: "app_token" });
        return jsonResponse({ code: 0, msg: "ok", app_access_token: appTok, expire: 7200 });
      }

      // Feishu Token
      if (
        (method === "POST" || method === "GET") &&
        (path === "/open-apis/authen/v1/oidc/access_token" ||
          path === "/open-apis/authen/v2/oauth/token" ||
          path === "/feishu/token")
      ) {
        await maybeTimeoutDelay("feishu", req.signal);
        const { data } = method === "POST" ? await parseBody(req) : { data: {} as Record<string, unknown> };
        const params: Record<string, unknown> = { ...query, ...data };
        const mode = effectiveMode("feishu");
        if (mode === "http_500") {
          return jsonResponse({ code: 500, msg: "internal error" }, 500);
        }
        const authHdr = headers.authorization;
        const clientId = asStr(params.client_id) ?? asStr(params.app_id);
        const clientSecret = asStr(params.client_secret) ?? asStr(params.app_secret);
        if (authHdr && /^Bearer\s+/i.test(authHdr)) {
          const bearer = authHdr.replace(/^Bearer\s+/i, "").trim();
          const appRec = tokens.get(bearer);
          if (scenario.registeredApps.feishu && (!appRec || appRec.kind !== "app")) {
            recordRequest(method, path, query, headers, params, false, { provider: "feishu", action: "token" });
            return jsonResponse({ code: 99991663, msg: "Invalid access token" }, 401);
          }
        } else {
          const sec = checkSecret("feishu", clientId, clientSecret);
          if (!sec.ok) {
            recordRequest(method, path, query, headers, params, false, { provider: "feishu", action: "token" });
            return jsonResponse({ code: 20001, msg: "invalid client credentials" }, 401);
          }
        }
        const code = asStr(params.code);
        if (mode === "invalid_code") {
          recordRequest(method, path, query, headers, params, false, { provider: "feishu", action: "token" });
          return jsonResponse({ code: 20003, msg: "invalid code" }, 400);
        }
        const consumed = consumeCode("feishu", code);
        if (!consumed.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: "feishu", action: "token", error: consumed.reason });
          return jsonResponse(
            { code: consumed.reason === "consumed" ? 20014 : 20003, msg: "invalid code" },
            400,
          );
        }
        const tok = mintUserToken(consumed.entry, "u-");
        recordRequest(method, path, query, headers, params, true, { provider: "feishu", action: "token" });
        return jsonResponse({
          code: 0,
          msg: "success",
          data: {
            access_token: tok.accessToken,
            refresh_token: tok.refreshToken,
            token_type: "Bearer",
            expires_in: 7199,
            refresh_expires_in: 2591999,
            scope: consumed.entry.scope || "contact:user.email:readonly",
          },
        });
      }

      // Feishu UserInfo
      if (method === "GET" && (path === "/open-apis/authen/v1/user_info" || path === "/feishu/userinfo")) {
        await maybeTimeoutDelay("feishu", req.signal);
        if (effectiveMode("feishu") === "http_500") {
          return jsonResponse({ code: 500, msg: "internal error" }, 500);
        }
        const bearer = headers.authorization?.replace(/^Bearer\s+/i, "");
        const rec = bearer ? tokens.get(bearer) : undefined;
        if (!rec || rec.kind !== "user" || rec.provider !== "feishu" || rec.expired || Date.now() > rec.expiresAt) {
          recordRequest(method, path, query, headers, null, false, { provider: "feishu", action: "userinfo" });
          return jsonResponse({ code: 99991663, msg: "invalid access token" }, 401);
        }
        recordRequest(method, path, query, headers, null, true, { provider: "feishu", action: "userinfo" });
        return jsonResponse({
          code: 0,
          msg: "success",
          data: {
            name: rec.fixture.name,
            en_name: rec.fixture.name,
            avatar_url: rec.fixture.avatar,
            avatar_thumb: rec.fixture.avatar,
            avatar_middle: rec.fixture.avatar,
            avatar_big: rec.fixture.avatar,
            open_id: rec.fixture.openid,
            union_id: rec.fixture.unionid,
            email: rec.fixture.email,
            enterprise_email: rec.fixture.email,
            user_id: rec.fixture.userid,
          },
        });
      }

      // WeCom Token (both corp gettoken and generic /wecom/token)
      if ((method === "GET" || method === "POST") && (path === "/cgi-bin/gettoken" || path === "/wecom/token")) {
        await maybeTimeoutDelay("wecom", req.signal);
        const { data } = method === "POST" ? await parseBody(req) : { data: {} as Record<string, unknown> };
        const params: Record<string, unknown> = { ...query, ...data };
        const mode = effectiveMode("wecom");
        if (mode === "http_500") {
          return jsonResponse({ errcode: 500, errmsg: "internal error" }, 500);
        }
        const corpId = asStr(params.corpid) ?? asStr(params.client_id) ?? asStr(params.appid);
        const corpSecret = asStr(params.corpsecret) ?? asStr(params.client_secret) ?? asStr(params.secret);
        const sec = checkSecret("wecom", corpId, corpSecret);
        if (!sec.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: "wecom", action: "token", error: sec.err });
          return jsonResponse(
            sec.err === "invalid_appid"
              ? { errcode: 40013, errmsg: "invalid corpid" }
              : { errcode: 40001, errmsg: "invalid credential" },
            scenario.httpErrorStatus ? 401 : 200,
          );
        }
        const code = asStr(params.code);
        if (code) {
          if (mode === "invalid_code") {
            return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, scenario.httpErrorStatus ? 400 : 200);
          }
          const consumed = consumeCode("wecom", code);
          if (!consumed.ok) {
            recordRequest(method, path, query, headers, params, false, { provider: "wecom", action: "token" });
            return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, scenario.httpErrorStatus ? 400 : 200);
          }
          const tok = mintUserToken(consumed.entry, "wecom_");
          recordRequest(method, path, query, headers, params, true, { provider: "wecom", action: "token" });
          return jsonResponse({
            errcode: 0,
            errmsg: "ok",
            access_token: tok.accessToken,
            expires_in: 7200,
          });
        }
        const corpTok = `wecom_at_${crypto.randomUUID()}`;
        tokens.set(corpTok, {
          accessToken: corpTok,
          refreshToken: "",
          provider: "wecom",
          openid: "",
          scope: "",
          expiresAt: Date.now() + 7200_000,
          expired: mode === "expired_token",
          fixture: buildFixture("wecom"),
          kind: "corp",
        });
        recordRequest(method, path, query, headers, params, true, { provider: "wecom", action: "token" });
        return jsonResponse({ errcode: 0, errmsg: "ok", access_token: corpTok, expires_in: 7200 });
      }

      // WeCom UserInfo
      if (
        method === "GET" &&
        (path === "/cgi-bin/user/getuserinfo" || path === "/cgi-bin/auth/getuserinfo" || path === "/wecom/userinfo")
      ) {
        await maybeTimeoutDelay("wecom", req.signal);
        const mode = effectiveMode("wecom");
        if (mode === "http_500") {
          return jsonResponse({ errcode: 500, errmsg: "internal error" }, 500);
        }
        const accessToken = query.access_token ?? headers.authorization?.replace(/^Bearer\s+/i, "");
        const rec = accessToken ? tokens.get(accessToken) : undefined;
        if (!rec || rec.provider !== "wecom" || rec.expired || Date.now() > rec.expiresAt) {
          recordRequest(method, path, query, headers, null, false, { provider: "wecom", action: "userinfo" });
          return jsonResponse({ errcode: 42001, errmsg: "access_token expired" }, scenario.httpErrorStatus ? 401 : 200);
        }
        let fixture = rec.fixture;
        if (query.code) {
          if (mode === "invalid_code") {
            return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, scenario.httpErrorStatus ? 400 : 200);
          }
          const consumed = consumeCode("wecom", query.code);
          if (!consumed.ok) {
            recordRequest(method, path, query, headers, null, false, { provider: "wecom", action: "userinfo" });
            return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, scenario.httpErrorStatus ? 400 : 200);
          }
          fixture = consumed.entry.fixture;
        } else if (rec.kind === "corp") {
          return jsonResponse({ errcode: 40029, errmsg: "invalid code" }, scenario.httpErrorStatus ? 400 : 200);
        }
        recordRequest(method, path, query, headers, null, true, { provider: "wecom", action: "userinfo" });
        if (fixture.external) {
          return jsonResponse({
            errcode: 0,
            errmsg: "ok",
            OpenId: fixture.openid,
            external_userid: `ext_${fixture.openid}`,
          });
        }
        const ticket = `ut_${crypto.randomUUID().slice(0, 12)}`;
        tokens.set(ticket, {
          ...rec,
          accessToken: ticket,
          fixture,
          kind: "user",
        });
        return jsonResponse({
          errcode: 0,
          errmsg: "ok",
          UserId: fixture.userid,
          DeviceId: "mock-device-01",
          open_userid: fixture.openid,
          user_ticket: ticket,
          expires_in: 1800,
        });
      }

      if (method === "POST" && path === "/cgi-bin/auth/getuserdetail") {
        await maybeTimeoutDelay("wecom", req.signal);
        const accessToken = query.access_token;
        const rec = accessToken ? tokens.get(accessToken) : undefined;
        if (!rec || rec.provider !== "wecom" || rec.expired) {
          return jsonResponse({ errcode: 42001, errmsg: "access_token expired" }, 401);
        }
        const { data } = await parseBody(req);
        const ticket = asStr(data.user_ticket);
        const ticketRec = ticket ? tokens.get(ticket) : undefined;
        const fixture = ticketRec?.fixture ?? rec.fixture;
        recordRequest(method, path, query, headers, data, true, { provider: "wecom", action: "getuserdetail" });
        return jsonResponse({
          errcode: 0,
          errmsg: "ok",
          userid: fixture.userid,
          email: fixture.email,
          mobile: fixture.phone,
          avatar: fixture.avatar,
          name: fixture.name,
        });
      }

      // DingTalk Token
      if ((method === "POST" || method === "GET") && (path === "/v1.0/oauth2/userAccessToken" || path === "/dingtalk/token")) {
        await maybeTimeoutDelay("dingtalk", req.signal);
        const { data } = method === "POST" ? await parseBody(req) : { data: {} as Record<string, unknown> };
        const params: Record<string, unknown> = { ...query, ...data };
        const mode = effectiveMode("dingtalk");
        if (mode === "http_500") {
          return jsonResponse({ code: "InternalError", message: "internal error" }, 500);
        }
        const clientId = asStr(params.clientId) ?? asStr(params.client_id);
        const clientSecret = asStr(params.clientSecret) ?? asStr(params.client_secret);
        const sec = checkSecret("dingtalk", clientId, clientSecret);
        if (!sec.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: "dingtalk", action: "token" });
          return jsonResponse({ code: "InvalidAuthentication", message: "invalid client credentials" }, 401);
        }
        if (mode === "invalid_code") {
          return jsonResponse({ code: "InvalidAuthentication", message: "invalid authCode" }, 400);
        }
        const code = asStr(params.code) ?? asStr(params.authCode);
        const consumed = consumeCode("dingtalk", code);
        if (!consumed.ok) {
          recordRequest(method, path, query, headers, params, false, { provider: "dingtalk", action: "token" });
          return jsonResponse({ code: "InvalidAuthentication", message: "invalid authCode" }, 400);
        }
        const tok = mintUserToken(consumed.entry, "dt_");
        recordRequest(method, path, query, headers, params, true, { provider: "dingtalk", action: "token" });
        return jsonResponse({
          accessToken: tok.accessToken,
          refreshToken: tok.refreshToken,
          expireIn: 7200,
          corpId: consumed.entry.fixture.corpId ?? "corp_mock_001",
          // Snake_case compatibility fields if generic adapter inspects them
          access_token: tok.accessToken,
          token_type: "Bearer",
          expires_in: 7200,
        });
      }

      // DingTalk UserInfo
      if (method === "GET" && (path === "/v1.0/contact/users/me" || path === "/dingtalk/userinfo")) {
        await maybeTimeoutDelay("dingtalk", req.signal);
        if (effectiveMode("dingtalk") === "http_500") {
          return jsonResponse({ code: "InternalError", message: "internal error" }, 500);
        }
        const token =
          headers["x-acs-dingtalk-access-token"] ?? headers.authorization?.replace(/^Bearer\s+/i, "");
        const rec = token ? tokens.get(token) : undefined;
        if (!rec || rec.provider !== "dingtalk" || rec.expired || Date.now() > rec.expiresAt) {
          recordRequest(method, path, query, headers, null, false, { provider: "dingtalk", action: "userinfo" });
          return jsonResponse({ code: "InvalidAuthentication", message: "invalid access token" }, 401);
        }
        recordRequest(method, path, query, headers, null, true, { provider: "dingtalk", action: "userinfo" });
        return jsonResponse({
          nick: rec.fixture.name,
          name: rec.fixture.name,
          unionId: rec.fixture.unionid,
          openId: rec.fixture.openid,
          avatarUrl: rec.fixture.avatar,
          mobile: rec.fixture.phone,
          stateCode: "86",
          email: rec.fixture.email,
        });
      }

      return jsonResponse({ errcode: 404, errmsg: `unknown route ${method} ${path}` }, 404);
    },
  });

  const port = server.port ?? requestedPort;
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    name: "china-social",
    baseUrl,
    port,
    async stop() {
      server.stop(true);
    },
    async reset() {
      const res = await fetch(`${baseUrl}/__mock/reset`, { method: "POST" });
      if (!res.ok) throw new Error(`reset failed: ${res.status}`);
    },
    async requests(filter) {
      const u = new URL(`${baseUrl}/__mock/requests`);
      if (filter?.limit) u.searchParams.set("limit", String(filter.limit));
      if (filter?.provider) u.searchParams.set("provider", filter.provider);
      if (filter?.action) u.searchParams.set("action", filter.action);
      const res = await fetch(u);
      const body = (await res.json()) as { items: MockRequestRecord[] };
      return body.items;
    },
    async setScenario(next) {
      const res = await fetch(`${baseUrl}/__mock/scenario`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(next),
      });
      if (!res.ok) throw new Error(`setScenario failed: ${res.status}`);
    },
  };
}

if (import.meta.main) {
  let port = Number(process.env.MONACA_CHINA_SOCIAL_MOCK_PORT ?? DEFAULT_MOCK_PORTS["china-social"]);
  for (let i = 0; i < process.argv.length; i++) {
    if (process.argv[i] === "--port" && process.argv[i + 1]) {
      port = Number(process.argv[i + 1]);
    }
  }
  const handle = await startChinaSocialMock({ port });
  console.log(JSON.stringify({ mock: handle.name, baseUrl: handle.baseUrl, port: handle.port }));
}
