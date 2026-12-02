/**
 * The browser half of a Monaca sign-in.
 *
 * `@monaca/node` runs on a server because it holds a session secret. A single-page application has
 * nowhere safe to keep one, so this module does the only thing a browser can do safely: PKCE with
 * no client secret, an in-memory access token, and the refresh token in `sessionStorage` — which a
 * closed tab destroys and which no other origin can read.
 *
 * What it deliberately does **not** do: store the access token in `localStorage`. An XSS that can
 * read `localStorage` would then hold a bearer token for the API until it expires; an in-memory
 * token dies with the page.
 */

/** The endpoints a browser client needs. Derived from the tenant slug by the caller's config. */
export interface BrowserConfig {
  /** The Monaca origin, e.g. `https://auth.example.com`. */
  baseUrl: string;
  /** The tenant slug. */
  tenant: string;
  /** The registered `client_id` of a **public** client. */
  clientId: string;
  /** The exact registered redirect URI. */
  redirectUri: string;
  /** Space-separated scopes. `openid` is added if missing. */
  scope?: string;
  /** Where the flow lives under the app's origin. Default `/auth`. */
  basePath?: string;
  /** Override for tests. */
  fetch?: typeof globalThis.fetch;
}

/** A verified set of claims plus the tokens the browser holds. */
export interface BrowserSession {
  /** The account id (`acc_…`). */
  sub: string;
  /** The verified id-token claims. */
  claims: Record<string, unknown>;
  /** The access token. Kept in memory only. */
  accessToken: string;
  /** Unix milliseconds at which `accessToken` stops working. */
  accessTokenExpiresAt: number;
  /** The refresh token, from `sessionStorage`. `null` without `offline_access`. */
  refreshToken: string | null;
}

/** The error shape this module throws, mirroring `@monaca/node`. */
export class BrowserAuthError extends Error {
  override readonly name = "BrowserAuthError";

  constructor(
    readonly code:
      | "invalid_config"
      | "state_mismatch"
      | "callback_incomplete"
      | "token_exchange_failed"
      | "invalid_id_token"
      | "provider_error",
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
  }
}

const VERIFIER_KEY = "monaca.pkce.verifier";
const STATE_KEY = "monaca.pkce.state";
const NONCE_KEY = "monaca.pkce.nonce";
const RETURN_TO_KEY = "monaca.pkce.returnTo";
const REFRESH_KEY = "monaca.refresh";

/** Resolve and validate the configuration once. */
export function resolveBrowserConfig(config: BrowserConfig): Required<Omit<BrowserConfig, "fetch">> & {
  fetch: typeof globalThis.fetch;
} {
  if (config.clientId.trim() === "") {
    throw new BrowserAuthError("invalid_config", "clientId must not be empty");
  }
  if (config.tenant.trim() === "") {
    throw new BrowserAuthError("invalid_config", "tenant must not be empty");
  }
  try {
    new URL(config.redirectUri);
  } catch {
    throw new BrowserAuthError("invalid_config", `redirectUri must be absolute`);
  }
  const requested = (config.scope ?? "openid profile email").split(/\s+/).filter(Boolean);
  const scope = requested.includes("openid") ? requested : ["openid", ...requested];
  return {
    baseUrl: config.baseUrl.replace(/\/+$/, ""),
    tenant: config.tenant,
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    scope: scope.join(" "),
    basePath: (config.basePath ?? "/auth").replace(/\/+$/, ""),
    fetch: config.fetch ?? globalThis.fetch,
  };
}

/** The tenant's endpoints, derived from the slug so a stale discovery document cannot move them. */
export function browserEndpoints(baseUrl: string, tenant: string) {
  const issuer = `${baseUrl.replace(/\/+$/, "")}/t/${tenant}`;
  return {
    issuer,
    authorize: `${issuer}/oauth2/authorize`,
    token: `${issuer}/oauth2/token`,
    jwks: `${issuer}/.well-known/jwks.json`,
  };
}

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * Build the authorize URL and stash the verifier, state and nonce for the callback.
 *
 * `sessionStorage`, not `localStorage`: the verifier must not outlive the tab, and a second tab
 * starting its own flow would otherwise overwrite the first one's verifier and break both.
 */
export async function beginSignIn(
  config: BrowserConfig,
  options: { returnTo?: string } = {},
): Promise<string> {
  const resolved = resolveBrowserConfig(config);
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const state = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const nonce = base64url(crypto.getRandomValues(new Uint8Array(16)));

  sessionStorage.setItem(VERIFIER_KEY, verifier);
  sessionStorage.setItem(STATE_KEY, state);
  sessionStorage.setItem(NONCE_KEY, nonce);
  sessionStorage.setItem(RETURN_TO_KEY, options.returnTo ?? "/");

  const endpoints = browserEndpoints(resolved.baseUrl, resolved.tenant);
  const url = new URL(endpoints.authorize);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", resolved.clientId);
  url.searchParams.set("redirect_uri", resolved.redirectUri);
  url.searchParams.set("scope", resolved.scope);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", base64url(new Uint8Array(digest)));
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}

/**
 * Finish the callback and return the session.
 *
 * The id token is verified against the tenant JWKS with `jose`, which is the same library the server
 * adapter uses. A browser cannot skip this step "because it is only a UI": the claims decide what the
 * UI shows, so an unverified token would let anyone display any identity.
 */
export async function completeSignIn(config: BrowserConfig): Promise<{
  session: BrowserSession;
  returnTo: string;
}> {
  const resolved = resolveBrowserConfig(config);
  const params = new URL(window.location.href);

  const providerError = params.searchParams.get("error");
  if (providerError !== null) {
    clearFlow();
    throw new BrowserAuthError(
      "provider_error",
      `the provider refused the sign-in: ${providerError}`,
    );
  }

  const code = params.searchParams.get("code");
  const state = params.searchParams.get("state");
  const verifier = sessionStorage.getItem(VERIFIER_KEY);
  const expectedState = sessionStorage.getItem(STATE_KEY);
  const nonce = sessionStorage.getItem(NONCE_KEY);
  const returnTo = sessionStorage.getItem(RETURN_TO_KEY) ?? "/";
  // Consume the flow before any await: a double-invoked callback (StrictMode, a retry) must not
  // find the verifier still present and exchange the same code twice.
  clearFlow();

  if (code === null || code === "") {
    throw new BrowserAuthError("callback_incomplete", "the callback carried no `code`");
  }
  if (verifier === null || expectedState === null || nonce === null) {
    throw new BrowserAuthError(
      "callback_incomplete",
      "no PKCE state in this tab; the sign-in was started elsewhere or the tab was reopened",
    );
  }
  if (state === null || state !== expectedState) {
    throw new BrowserAuthError(
      "state_mismatch",
      "the callback's `state` did not match the flow that started here",
    );
  }

  const endpoints = browserEndpoints(resolved.baseUrl, resolved.tenant);
  const response = await resolved.fetch(endpoints.token, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: resolved.redirectUri,
      client_id: resolved.clientId,
      code_verifier: verifier,
    }).toString(),
  });
  if (!response.ok) {
    throw new BrowserAuthError(
      "token_exchange_failed",
      `the token endpoint answered ${response.status}`,
    );
  }

  const tokens = (await response.json()) as {
    access_token: string;
    expires_in: number;
    id_token?: string;
    refresh_token?: string;
  };
  if (typeof tokens.id_token !== "string" || tokens.id_token === "") {
    throw new BrowserAuthError(
      "invalid_id_token",
      "the token response carried no id_token; is `openid` in the scope?",
    );
  }

  const claims = await verifyIdToken(resolved, tokens.id_token, nonce);
  const sub = claims.sub;
  if (typeof sub !== "string" || sub === "") {
    throw new BrowserAuthError("invalid_id_token", "the id token carried no `sub`");
  }

  // The refresh token is the one thing worth persisting: it is useless without the token endpoint's
  // cooperation, and `sessionStorage` clears it when the tab closes.
  if (typeof tokens.refresh_token === "string" && tokens.refresh_token !== "") {
    sessionStorage.setItem(REFRESH_KEY, tokens.refresh_token);
  }

  return {
    session: {
      sub,
      claims,
      accessToken: tokens.access_token,
      accessTokenExpiresAt: Date.now() + Math.max(0, tokens.expires_in) * 1000,
      refreshToken: sessionStorage.getItem(REFRESH_KEY),
    },
    returnTo,
  };
}

/** Verify signature, issuer, audience, expiry and nonce — in that order of consequence. */
async function verifyIdToken(
  resolved: ReturnType<typeof resolveBrowserConfig>,
  idToken: string,
  expectedNonce: string,
): Promise<Record<string, unknown>> {
  const { createLocalJWKSet, jwtVerify } = await import("jose");
  const endpoints = browserEndpoints(resolved.baseUrl, resolved.tenant);
  const jwksResponse = await resolved.fetch(endpoints.jwks, {
    headers: { accept: "application/json" },
  });
  if (!jwksResponse.ok) {
    throw new BrowserAuthError("invalid_id_token", `the JWKS answered ${jwksResponse.status}`);
  }
  const jwks = (await jwksResponse.json()) as { keys: never[] };

  let payload: Record<string, unknown>;
  try {
    const result = await jwtVerify(idToken, createLocalJWKSet(jwks), {
      issuer: endpoints.issuer,
      audience: resolved.clientId,
      // Pinned: without it a token claiming `alg: none` or an HMAC algorithm keyed with the public
      // key would verify, which is the classic JWS confusion attack.
      algorithms: ["ES256"],
      clockTolerance: 5,
    });
    payload = result.payload as Record<string, unknown>;
  } catch (cause) {
    throw new BrowserAuthError(
      "invalid_id_token",
      `the id token did not verify: ${cause instanceof Error ? cause.message : String(cause)}`,
      { cause },
    );
  }

  if (payload.nonce !== expectedNonce) {
    throw new BrowserAuthError(
      "invalid_id_token",
      "the id token's nonce does not match this sign-in attempt",
    );
  }
  return payload;
}

/** Clear the in-flight flow keys. Safe to call when they are absent. */
export function clearFlow(): void {
  for (const key of [VERIFIER_KEY, STATE_KEY, NONCE_KEY, RETURN_TO_KEY]) {
    sessionStorage.removeItem(key);
  }
}

/** The stored refresh token, if any. */
export function storedRefreshToken(): string | null {
  return sessionStorage.getItem(REFRESH_KEY);
}

/** Forget everything this module stored. Call on sign-out. */
export function clearAll(): void {
  clearFlow();
  sessionStorage.removeItem(REFRESH_KEY);
}

/** The path the app should return to after sign-in, as recorded when the flow began. */
export function pendingReturnTo(): string {
  return sessionStorage.getItem(RETURN_TO_KEY) ?? "/";
}

/** Whether the current URL looks like the callback the flow will land on. */
export function isCallbackUrl(config: BrowserConfig): boolean {
  const resolved = resolveBrowserConfig(config);
  return new URL(resolved.redirectUri).pathname === window.location.pathname;
}
