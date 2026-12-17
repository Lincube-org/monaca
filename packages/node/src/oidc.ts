import {
  createLocalJWKSet,
  decodeJwt,
  jwtVerify,
  type JSONWebKeySet,
  type JWTPayload,
  type JWTVerifyGetKey,
} from "jose";
import type { ResolvedConfig } from "./config.ts";
import { endpointsFor } from "./config.ts";
import { MonacaAuthError } from "./errors.ts";

/** The id-token claims this adapter surfaces. Monaca adds `tid`/`org`/`roles` on top of OIDC. */
export interface IdTokenClaims extends JWTPayload {
  /** Tenant id (`ten_…`). */
  tid?: string;
  /** Organization id (`org_…`). */
  org?: string;
  /** The account's tenant-role names. */
  roles?: string[];
  /** The account's role names inside `org`. */
  org_roles?: string[];
  email?: string;
  name?: string;
  picture?: string;
}

/** What the token endpoint returns. `refresh_token` is only present with `offline_access`. */
export interface TokenSet {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope?: string;
  id_token: string;
  refresh_token?: string;
}

export interface ExchangeCodeOptions {
  code: string;
  codeVerifier: string;
  /** The `nonce` sent on the authorize request; the id token must echo it. */
  nonce: string;
}

/** How long a fetched key set is trusted before it is read again. */
const JWKS_MAX_AGE_MS = 600_000;

/**
 * The provider half: discovery, key set, token exchange and id-token verification.
 *
 * Each instance owns its caches for one configuration, so a multi-tenant process holds one client
 * per tenant rather than one global key set.
 */
export class OidcProvider {
  readonly endpoints;
  #discovery: Record<string, unknown> | null = null;
  #keySet: { resolver: JWTVerifyGetKey; fetchedAt: number } | null = null;

  constructor(
    private readonly config: ResolvedConfig,
    private readonly options: { discovery?: boolean } = {},
  ) {
    this.endpoints = endpointsFor(config);
  }

  /** The authorize URL for one flow. `prompt=none` makes it a silent check. */
  authorizeUrl(params: {
    state: string;
    nonce: string;
    codeChallenge: string;
    prompt?: "none" | "consent" | "login";
    loginHint?: string;
    maxAge?: number;
  }): string {
    const url = new URL(this.endpoints.authorize);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.config.clientId);
    url.searchParams.set("redirect_uri", this.config.redirectUri);
    url.searchParams.set("scope", this.config.scope);
    url.searchParams.set("state", params.state);
    url.searchParams.set("nonce", params.nonce);
    url.searchParams.set("code_challenge", params.codeChallenge);
    url.searchParams.set("code_challenge_method", "S256");
    // `prompt` is omitted rather than sent empty: an empty value is not the same as absent, and
    // some providers reject it.
    if (params.prompt !== undefined) url.searchParams.set("prompt", params.prompt);
    if (params.loginHint !== undefined) url.searchParams.set("login_hint", params.loginHint);
    if (params.maxAge !== undefined) url.searchParams.set("max_age", String(params.maxAge));
    return url.toString();
  }

  /**
   * The tenant's discovery document, read once and cached.
   *
   * It is not used to find the endpoints — those are derived from the tenant slug, so a compromised
   * or stale document cannot redirect the flow to another host. It is fetched only to confirm the
   * issuer, and a deployment can turn even that off.
   */
  async discovery(): Promise<Record<string, unknown>> {
    if (this.#discovery !== null) return this.#discovery;
    if (this.options.discovery === false) return {};
    const body = (await this.#getJson(this.endpoints.discovery)) as Record<string, unknown>;
    if (typeof body.issuer === "string" && body.issuer !== this.endpoints.issuer) {
      throw new MonacaAuthError(
        "invalid_config",
        `discovery issuer ${body.issuer} does not match the configured tenant issuer ` +
          `${this.endpoints.issuer}`,
      );
    }
    this.#discovery = body;
    return body;
  }

  /**
   * Exchange an authorization code and return a verified id token with the token set.
   *
   * The id token is **verified**, not decoded: signature against the tenant JWKS, `iss` exact,
   * `aud` equal to this client, `exp` in the future, and `nonce` equal to the value this flow
   * generated. Decoding alone would prove nothing — any client can mint a token-shaped string.
   */
  async exchangeCode(
    options: ExchangeCodeOptions,
  ): Promise<{ tokens: TokenSet; claims: IdTokenClaims }> {
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code: options.code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      code_verifier: options.codeVerifier,
    });

    const headers: Record<string, string> = {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    };
    if (this.config.clientSecret !== undefined) {
      // `client_secret_post` rather than `client_secret_basic`: the form is already assembled and a
      // second encoding of the secret in a header is one more place for a mismatch to hide. The
      // registered `token_endpoint_auth_method` decides which the server accepts.
      form.set("client_secret", this.config.clientSecret);
    }

    const response = await this.config.fetch(this.endpoints.token, {
      method: "POST",
      headers,
      body: form.toString(),
    });

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new MonacaAuthError(
        "token_exchange_failed",
        `the token endpoint answered ${response.status}: ${truncate(text, 400)}`,
      );
    }

    const tokens = (await response.json()) as TokenSet;
    if (typeof tokens.id_token !== "string" || tokens.id_token === "") {
      throw new MonacaAuthError(
        "invalid_id_token",
        "the token response carried no id_token; is `openid` in the requested scope?",
      );
    }

    const claims = await this.verifyIdToken(tokens.id_token, options.nonce);
    return { tokens, claims };
  }

  /**
   * Redeem a refresh token for a new token set.
   *
   * The refreshed id token is still verified, including its `nonce`. Monaca echoes the original
   * flow's nonce on a refresh, and `expectedNonce` is therefore the value from the session's
   * stored claims rather than a fresh one — a refresh is a continuation of the same sign-in, not a
   * new one.
   */
  async refreshTokens(
    refreshToken: string,
    expectedNonce: string,
  ): Promise<{ tokens: TokenSet; claims: IdTokenClaims }> {
    const form = new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: this.config.clientId,
    });
    if (this.config.clientSecret !== undefined) {
      form.set("client_secret", this.config.clientSecret);
    }

    const response = await this.config.fetch(this.endpoints.token, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: form.toString(),
    });

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new MonacaAuthError(
        "token_exchange_failed",
        `the refresh was refused with ${response.status}: ${truncate(text, 400)}`,
      );
    }

    const tokens = (await response.json()) as TokenSet;
    if (typeof tokens.id_token !== "string" || tokens.id_token === "") {
      throw new MonacaAuthError("invalid_id_token", "the refresh carried no id_token");
    }
    const claims = await this.verifyIdToken(tokens.id_token, expectedNonce);
    return { tokens, claims };
  }

  /**
   * Verify an id token against the tenant key set.
   *
   * `algorithms` is pinned to ES256. Without pinning, a token claiming `alg: none` or an HMAC
   * algorithm keyed with the public key would be accepted — the classic JWS confusion attack.
   */
  async verifyIdToken(idToken: string, expectedNonce: string): Promise<IdTokenClaims> {
    let payload: IdTokenClaims;
    try {
      payload = await this.#verify(idToken, await this.#resolveKeys());
    } catch (error) {
      // A new kid is the one failure that proves the cached key set is stale. Refresh once so a
      // provider rotation takes effect immediately. Bad signatures with a known kid never trigger
      // a fetch, which avoids turning forged tokens into an unbounded JWKS request oracle.
      if (!isUnknownKid(error)) throw error;
      const resolver = createLocalJWKSet(await this.#fetchJwks());
      this.#keySet = { resolver, fetchedAt: this.config.now() };
      payload = await this.#verify(idToken, resolver);
    }
    assertNonce(payload, expectedNonce);
    return payload;
  }

  async #verify(idToken: string, resolver: JWTVerifyGetKey): Promise<IdTokenClaims> {
    try {
      const result = await jwtVerify(idToken, resolver, {
        issuer: this.endpoints.issuer,
        audience: this.config.clientId,
        algorithms: ["ES256"],
        currentDate: new Date(this.config.now()),
        // A small tolerance is not leniency about expiry: it absorbs clock drift between this
        // process and the provider, which is otherwise a random 401 nobody can reproduce.
        clockTolerance: 5,
      });
      return result.payload as IdTokenClaims;
    } catch (cause) {
      throw new MonacaAuthError(
        "invalid_id_token",
        `the id token did not verify: ${cause instanceof Error ? cause.message : String(cause)}`,
        { cause },
      );
    }
  }

  /**
   * Resolve the key set to verify against, re-fetching when a rotation is suspected.
   *
   * The retry exists for one real situation: the provider rotated its signing key, this process
   * still holds the old set, and the token names a `kid` the old set does not contain. Retrying
   * only on a verification *failure* (never on a forged token that happens to fail) keeps the
   * cost at one extra fetch after a rotation and zero on the normal path.
   */
  async #resolveKeys(): Promise<JWTVerifyGetKey> {
    const stale =
      this.#keySet === null || this.config.now() - this.#keySet.fetchedAt > JWKS_MAX_AGE_MS;
    if (!stale && this.#keySet !== null) return this.#keySet.resolver;

    const jwks = await this.#fetchJwks();
    const resolver = createLocalJWKSet(jwks);
    this.#keySet = { resolver, fetchedAt: this.config.now() };
    return resolver;
  }

  async #fetchJwks(): Promise<JSONWebKeySet> {
    const body = (await this.#getJson(this.endpoints.jwks)) as { keys?: unknown };
    if (!Array.isArray(body.keys) || body.keys.length === 0) {
      throw new MonacaAuthError(
        "provider_unreachable",
        `${this.endpoints.jwks} returned no keys`,
      );
    }
    return { keys: body.keys as JSONWebKeySet["keys"] };
  }

  async #getJson(url: string): Promise<unknown> {
    let response: Response;
    try {
      response = await this.config.fetch(url, { headers: { accept: "application/json" } });
    } catch (cause) {
      throw new MonacaAuthError("provider_unreachable", `could not reach ${url}`, { cause });
    }
    if (!response.ok) {
      throw new MonacaAuthError("provider_unreachable", `${url} answered ${response.status}`);
    }
    return response.json();
  }
}

function isUnknownKid(error: unknown): boolean {
  if (!(error instanceof MonacaAuthError)) return false;
  let cause: unknown = error;
  while (cause instanceof Error) {
    const code = (cause as Error & { code?: unknown }).code;
    if (code === "ERR_JWKS_NO_MATCHING_KEY") return true;
    cause = cause.cause;
  }
  return false;
}

function assertNonce(payload: IdTokenClaims, expected: string): void {
  // `nonce` binds the token to this flow. Without it, a token minted for another sign-in (or
  // replayed from an earlier one) would be accepted as this user's.
  const nonce = payload.nonce;
  if (typeof nonce !== "string" || nonce !== expected) {
    throw new MonacaAuthError(
      "invalid_id_token",
      "the id token's nonce does not match this sign-in attempt",
    );
  }
}

/** Decode without verifying. Exported for diagnostics only; never authenticate with it. */
export function decodeIdTokenUnsafe(idToken: string): IdTokenClaims {
  return decodeJwt(idToken) as IdTokenClaims;
}

function truncate(text: string, limit: number): string {
  return text.length <= limit ? text : `${text.slice(0, limit)}…`;
}
