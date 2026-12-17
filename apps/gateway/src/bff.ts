/**
 * The console BFF (contract §9).
 *
 * The browser never holds a token: it holds one opaque HttpOnly session cookie. The gateway
 * keeps the account's access/refresh tokens in memory, signs the user in through the
 * authorization-code + PKCE flow against the server's protocol endpoints, and rewrites
 * `/bff/api/*` to the server's `/v1/*` with the session's bearer attached — refreshing it
 * first when it expires within 30 s.
 *
 * Route order matters: `/bff/session` and `/bff/api/session` (the path the console's client
 * actually calls, `apps/console/src/api/client.ts`) are registered before the `/bff/api/*`
 * catch-all so the rewrite never turns them into `/v1/session`.
 */
import { randomBytes } from "node:crypto";
import type { Context, Hono } from "hono";
import type { Logger } from "@monaca/kernel";
import { problemResponse } from "@monaca/mcp";
import { forward, isSafeProxyPath } from "./proxy.ts";
import type { GatewayConfig } from "./config.ts";
import {
  clearSessionCookie,
  readCookie,
  serializeSessionCookie,
  type BffOrg,
  type BffRole,
  type BffSession,
  type ManagementTier,
  type RefreshOutcome,
  type SessionStorage,
} from "./sessions.ts";

/** Refresh the access token this long before it actually expires (§9). */
const REFRESH_WINDOW_MS = 30 * 1000;
const UPSTREAM_TIMEOUT_MS = 10 * 1000;

export interface BffDeps {
  readonly config: GatewayConfig;
  readonly sessions: SessionStorage;
  readonly logger: Logger;
}

/** Thrown when a `/bff/api/*` request has no usable session; turned into a 401. */
class UnauthenticatedError extends Error {}

interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

function base64UrlJson(segment: string | undefined): Record<string, unknown> | undefined {
  if (segment === undefined) return undefined;
  try {
    const parsed: unknown = JSON.parse(Buffer.from(segment, "base64url").toString("utf8"));
    return typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** Decodes an id_token payload. The token came over a direct server hop; claims are read, not re-verified. */
function decodeIdToken(idToken: string | undefined): { accountId: string; email: string } | undefined {
  const claims = decodeJwtPayload(idToken);
  const accountId = claims?.sub;
  if (typeof accountId !== "string" || accountId === "") return undefined;
  const email = claims?.email;
  return { accountId, email: typeof email === "string" ? email : "" };
}

function decodeJwtPayload(token: string | undefined): Record<string, unknown> | undefined {
  if (token === undefined) return undefined;
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  return base64UrlJson(parts[1]);
}

/** One token-endpoint call; the console client authenticates with `client_secret_basic` (§5.7). */
async function tokenRequest(
  deps: BffDeps,
  params: Record<string, string>,
): Promise<{ ok: true; body: TokenResponse } | { ok: false; status: number; body: string }> {
  const { config } = deps;
  const basic = Buffer.from(`${config.consoleClientId}:${config.consoleClientSecret}`).toString("base64");
  try {
    const response = await fetch(new URL(`/t/${encodeURIComponent(config.tenant)}/oauth2/token`, config.serverUrl), {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${basic}`,
        accept: "application/json",
      },
      body: new URLSearchParams(params).toString(),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    const text = await response.text();
    if (!response.ok) return { ok: false, status: response.status, body: text };
    return { ok: true, body: JSON.parse(text) as TokenResponse };
  } catch (error) {
    return { ok: false, status: 0, body: error instanceof Error ? error.message : String(error) };
  }
}

async function revokeRefreshToken(deps: BffDeps, refreshToken: string): Promise<boolean> {
  const { config } = deps;
  const basic = Buffer.from(`${config.consoleClientId}:${config.consoleClientSecret}`).toString("base64");
  try {
    const response = await fetch(new URL(`/t/${encodeURIComponent(config.tenant)}/oauth2/revoke`, config.serverUrl), {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${basic}`,
        accept: "application/json",
      },
      body: new URLSearchParams({ token: refreshToken, token_type_hint: "refresh_token" }).toString(),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    return response.ok;
  } catch (error) {
    deps.logger.warn("bff: upstream refresh revocation failed", {
      error: error instanceof Error ? error.message : String(error),
    });
    return false;
  }
}

interface MeResponse {
  management?: unknown;
  roles?: unknown;
  is_tenant_admin?: unknown;
  /** Every organization the account belongs to, with its role there (R3). */
  orgs?: { slug?: unknown; role?: unknown }[];
}

/**
 * The signed-in account's current management tier and roles (§6.2 `/v1/me`).
 *
 * The console uses this to hide write controls a read-only operator cannot use. A failed lookup
 * falls back to the most restrictive tier: the server still rejects every mutation, so a stale
 * gateway must not pretend the caller can write.
 */
async function lookupMe(
  deps: BffDeps,
  accessToken: string,
): Promise<{ management: ManagementTier; roles: BffRole[]; isTenantAdmin: boolean; orgs: BffOrg[] }> {
  const { config } = deps;
  try {
    const response = await fetch(new URL("/v1/me", config.serverUrl), {
      headers: { authorization: `Bearer ${accessToken}`, accept: "application/json" },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    if (!response.ok) {
      deps.logger.warn("bff: /v1/me lookup failed", { status: response.status });
      return { management: "none", roles: [], isTenantAdmin: false, orgs: [] };
    }
    const body = (await response.json()) as MeResponse;
    const management: ManagementTier =
      body.management === "read" || body.management === "write" || body.management === "full"
        ? body.management
        : "none";
    const roles = Array.isArray(body.roles)
      ? (body.roles as BffRole[]).filter(
          (role) =>
            typeof role === "object" &&
            role !== null &&
            typeof role.id === "string" &&
            typeof role.name === "string" &&
            Array.isArray(role.permissions),
        )
      : [];
    // The org list is the same lookup: `/v1/me` reports every membership, so the BFF no longer
    // guesses from the default org's member list — that guess hid every org but one, and 403'd for
    // an ordinary member whose org list is a private fact about them.
    const orgs: BffOrg[] = Array.isArray(body.orgs)
      ? body.orgs.flatMap((entry) =>
          typeof entry === "object" &&
          entry !== null &&
          typeof entry.slug === "string" &&
          entry.slug.length > 0
            ? [{ slug: entry.slug, role: typeof entry.role === "string" ? entry.role : "member" }]
            : [],
        )
      : [];
    return { management, roles, isTenantAdmin: body.is_tenant_admin === true, orgs };
  } catch (error) {
    deps.logger.warn("bff: /v1/me lookup error", {
      error: error instanceof Error ? error.message : String(error),
    });
    return { management: "none", roles: [], isTenantAdmin: false, orgs: [] };
  }
}

async function currentSession(c: Context, deps: BffDeps): Promise<BffSession | undefined> {
  const id = readCookie(c.req.header("cookie"), deps.config.sessionCookieName);
  return await deps.sessions.get(id);
}

function redirect(location: string, setCookie?: string | readonly string[]): Response {
  const headers = new Headers({ location });
  for (const cookie of typeof setCookie === "string" ? [setCookie] : setCookie ?? []) headers.append("set-cookie", cookie);
  return new Response(null, { status: 302, headers });
}

function invalidLogin(config: GatewayConfig): Response {
  const response = problem(400, "MONACA_LOGIN_STATE_INVALID", "Invalid login state", "Start the sign-in again from /bff/login.");
  response.headers.append("set-cookie", clearSessionCookie(config.loginCookieName, config.sessionSecureCookie));
  return response;
}

function problem(status: number, code: string, title: string, detail?: string): Response {
  return problemResponse({ code, status, title, detail });
}

/** Cookie-authenticated mutations accept only same-origin browser requests. */
function sameOriginRequest(request: Request, publicBaseUrl: string): boolean {
  const origin = request.headers.get("origin");
  if (origin !== null) {
    try {
      return new URL(origin).origin === new URL(publicBaseUrl).origin;
    } catch {
      return false;
    }
  }
  return request.headers.get("sec-fetch-site") === "same-origin";
}

function matchesSafeMethod(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

/** Refreshes the access token when it expires inside the 30 s window; throws when the session is dead. */
async function ensureFreshToken(session: BffSession, deps: BffDeps): Promise<void> {
  if (session.tokens.expiresAt - Date.now() > REFRESH_WINDOW_MS) return;
  const expectedAccessToken = session.tokens.accessToken;
  const outcome: RefreshOutcome = await deps.sessions.refreshTokens(
    session.id,
    expectedAccessToken,
    async (refreshToken) => {
      const result = await tokenRequest(deps, {
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: deps.config.consoleClientId,
      });
      return result.ok
        ? {
            ok: true,
            tokens: {
              accessToken: result.body.access_token,
              refreshToken: result.body.refresh_token ?? refreshToken,
              expiresAt: Date.now() + result.body.expires_in * 1000,
            },
          }
        : { ok: false, status: result.status };
    },
  );
  if (outcome.kind === "current" || outcome.kind === "updated") {
    session.tokens = outcome.tokens;
    return;
  }
  if (outcome.kind === "no_refresh" || outcome.kind === "missing") {
    deps.sessions.destroy(session.id);
    throw new UnauthenticatedError("no refresh token");
  }
  if (outcome.kind === "failed" && outcome.status >= 400 && outcome.status < 500) {
    deps.logger.warn("bff: token refresh rejected", { status: outcome.status });
    deps.sessions.destroy(session.id);
    throw new UnauthenticatedError("refresh rejected");
  }
  deps.logger.warn("bff: token refresh temporarily unavailable", {
    status: outcome.kind === "failed" ? outcome.status : 0,
  });
  throw new UnauthenticatedError("refresh temporarily unavailable");
}

export function registerBffRoutes(app: Hono, deps: BffDeps): void {
  const { config, sessions, logger } = deps;

  // --- sign-in --------------------------------------------------------------------------------

  app.get("/bff/login", async () => {
    const browserCookie = randomBytes(32).toString("base64url");
    const ticket = await sessions.createTicket(browserCookie);
    const params = new URLSearchParams({
      response_type: "code",
      client_id: config.consoleClientId,
      redirect_uri: config.consoleRedirectUri,
      scope: config.consoleScopes,
      state: ticket.state,
      nonce: ticket.nonce,
      code_challenge: ticket.codeChallenge,
      code_challenge_method: "S256",
      // The console manages one org; the Monaca extension pins it (§6.1).
      organization: config.bffDefaultOrg,
      // The BFF asks for a token whose audience is the management API (§6.2).
      resource: `${config.publicBaseUrl}/v1`,
    });
    logger.debug("bff: login redirect", { tenant: config.tenant });
    return redirect(
      `${config.publicBaseUrl}/t/${encodeURIComponent(config.tenant)}/oauth2/authorize?${params}`,
      serializeSessionCookie({ name: config.loginCookieName, value: browserCookie, maxAgeSecs: 600, secure: config.sessionSecureCookie }),
    );
  });

  app.get("/bff/callback", async (c) => {
    const url = new URL(c.req.url);
    const browserCookie = readCookie(c.req.header("cookie"), config.loginCookieName);
    const error = url.searchParams.get("error");
    if (error !== null) {
      logger.warn("bff: authorize failed", { error });
      return redirect(config.consoleUrl, clearSessionCookie(config.loginCookieName, config.sessionSecureCookie));
    }

    const code = url.searchParams.get("code");
    const ticket = await sessions.consumeTicket(url.searchParams.get("state"), browserCookie ?? "");
    if (browserCookie === undefined || code === null || ticket === undefined) return invalidLogin(config);

    const exchanged = await tokenRequest(deps, {
      grant_type: "authorization_code",
      code,
      redirect_uri: config.consoleRedirectUri,
      client_id: config.consoleClientId,
      code_verifier: ticket.codeVerifier,
    });
    if (!exchanged.ok) {
      logger.warn("bff: code exchange rejected", { status: exchanged.status });
      const response = problem(502, "MONACA_TOKEN_EXCHANGE_FAILED", "Token exchange failed", "The server refused the authorization code.");
      response.headers.append("set-cookie", clearSessionCookie(config.loginCookieName, config.sessionSecureCookie));
      return response;
    }

    const identity = decodeIdToken(exchanged.body.id_token);
    if (identity === undefined) {
      logger.warn("bff: token response carried no usable id_token");
      const response = problem(502, "MONACA_TOKEN_EXCHANGE_FAILED", "Token exchange failed", "The server response carried no id_token.");
      response.headers.append("set-cookie", clearSessionCookie(config.loginCookieName, config.sessionSecureCookie));
      return response;
    }

    const me = await lookupMe(deps, exchanged.body.access_token);
    const orgs = me.orgs;
    const session = await sessions.createSession({
      tenant: config.tenant,
      accountId: identity.accountId,
      email: identity.email,
      orgs,
      management: me.management,
      roles: me.roles,
      isTenantAdmin: me.isTenantAdmin,
      tokens: {
        accessToken: exchanged.body.access_token,
        refreshToken: exchanged.body.refresh_token,
        expiresAt: Date.now() + exchanged.body.expires_in * 1000,
      },
    });

    logger.info("bff: session created", { account_id: session.accountId, orgs: orgs.map((o) => o.slug) });
    return redirect(config.consoleUrl, [
      serializeSessionCookie({ name: config.sessionCookieName, value: session.id, maxAgeSecs: config.sessionTtlSecs, secure: config.sessionSecureCookie }),
      clearSessionCookie(config.loginCookieName, config.sessionSecureCookie),
    ]);
  });

  // --- sign-out -------------------------------------------------------------------------------

  app.post("/bff/logout", async (c) => {
    if (!sameOriginRequest(c.req.raw, config.publicBaseUrl)) {
      return problem(403, "MONACA_CSRF_BLOCKED", "Cross-origin request refused");
    }
    const id = readCookie(c.req.header("cookie"), config.sessionCookieName);
    const session = await sessions.get(id);
    if (session?.tokens.refreshToken !== undefined) {
      await revokeRefreshToken(deps, session.tokens.refreshToken);
    }
    await sessions.destroy(id);
    logger.debug("bff: logout", { had_session: id !== undefined });
    // Destroying the BFF session is not signing out: the IdP still holds its own session cookie, so
    // the very next /bff/login would complete silently and put the person back in. The browser has
    // to visit the OP's end-session endpoint, and only this process knows its address.
    const endSession = new URL(`/t/${encodeURIComponent(config.tenant)}/oauth2/end-session`, config.publicBaseUrl);
    endSession.searchParams.set("client_id", config.consoleClientId);
    return c.json(
      { logout_url: endSession.toString() },
      200,
      { "set-cookie": clearSessionCookie(config.sessionCookieName, config.sessionSecureCookie) },
    );
  });

  // --- session --------------------------------------------------------------------------------
  // The contract's path and the console client's actual path both land here (§9 vs.
  // apps/console/src/api/client.ts, which prefixes every call with /bff/api).

  const sessionPayload = (session: BffSession | undefined) => ({
    authenticated: session !== undefined,
    account_id: session?.accountId ?? "",
    email: session?.email ?? "",
    tenant: config.tenant,
    // Where the signed-in person manages their own security (password, second factor, devices).
    // The console cannot derive this: the hosted account centre lives on the sign-in origin, and a
    // hard-coded link would break the first time a deployment moves it.
    account_url: `${config.authUiUrl}/account/${encodeURIComponent(config.tenant)}`,
    orgs: session?.orgs ?? [],
    management: session?.management ?? "none",
    roles: session?.roles ?? [],
    is_tenant_admin: session?.isTenantAdmin ?? false,
  });

  app.get("/bff/session", async (c) => c.json(sessionPayload(await currentSession(c, deps))));
  app.get("/bff/api/session", async (c) => c.json(sessionPayload(await currentSession(c, deps))));

  // --- management API rewrite ------------------------------------------------------------------

  app.all("/bff/api/*", async (c) => {
    const incoming = new URL(c.req.url);
    if (!isSafeProxyPath(incoming.pathname) || !incoming.pathname.startsWith("/bff/api/")) {
      return c.notFound();
    }
    if (!matchesSafeMethod(c.req.method) && !sameOriginRequest(c.req.raw, config.publicBaseUrl)) {
      return problem(403, "MONACA_CSRF_BLOCKED", "Cross-origin request refused");
    }
    let session: BffSession | undefined;
    try {
      session = await currentSession(c, deps);
      if (session === undefined) throw new UnauthenticatedError("no session");
      await ensureFreshToken(session, deps);
    } catch (error) {
      if (error instanceof UnauthenticatedError) {
        return problem(401, "MONACA_UNAUTHENTICATED", "Not signed in", "The BFF session is missing or expired.");
      }
      throw error;
    }

    const rest = incoming.pathname.slice("/bff/api".length);
    const upstreamPath = `/v1${rest}`;
    if (!isSafeProxyPath(upstreamPath)) return c.notFound();
    const upstream = new URL(`${upstreamPath}${incoming.search}`, config.serverUrl);
    logger.debug("bff: api rewrite", { path: c.req.path, upstream: upstream.pathname });
    const response = await forward(c.req.raw, upstream, {
      extraHeaders: { authorization: `Bearer ${session.tokens.accessToken}` },
    });

    // R7-04: a 403 means the server has already decided this caller may not do that, so the tier
    // cached at sign-in is stale. Re-read `/v1/me` and remember it, so the console stops offering
    // the control without waiting for the next sign-in. The 403 itself is returned unchanged — a
    // failed refresh must not turn a refusal into a success or into a different failure.
    if (response.status === 403) {
      const me = await lookupMe(deps, session.tokens.accessToken);
      await deps.sessions.updateAuthorization(session.id, me);
    }
    return response;
  });
}
