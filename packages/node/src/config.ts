import { MonacaAuthError } from "./errors.ts";

/** Configuration for {@link createMonacaAuth}. */
export interface MonacaAuthOptions {
  /** The Monaca origin, e.g. `https://auth.example.com`. No trailing slash needed. */
  baseUrl: string;
  /** The tenant slug, which is the first path segment of every tenant URL. */
  tenant: string;
  /** The registered `client_id`. */
  clientId: string;
  /**
   * The client secret, for a **confidential** client.
   *
   * Omit it for a public client. A server that can keep a secret should use a confidential client:
   * PKCE protects a public client against code interception, but it does not authenticate the
   * client, so a confidential client is strictly stronger where the secret can be held.
   */
  clientSecret?: string;
  /** The exact `redirect_uri` registered on the client. A mismatch is refused at authorize time. */
  redirectUri: string;
  /**
   * Space-separated scopes. `openid` is implied and added if missing — without it there is no id
   * token, and the adapter has nothing to verify.
   */
  scope?: string;
  /**
   * Secret used to encrypt and authenticate the session cookie. At least 32 bytes of entropy.
   *
   * There is no default. A generated-at-boot secret would silently invalidate every session on
   * restart, and a hard-coded one would be a public key; both are worse than refusing to start.
   */
  sessionSecret: string;
  /** Where the flow lives under the application's own origin. Default `/auth`. */
  basePath?: string;
  /**
   * How long a session cookie stays valid, in seconds. Default one hour.
   *
   * This is the adapter's own bound, independent of the provider's token lifetime: the cookie is
   * re-validated against `exp` on every read, so a shorter value here is always safe.
   */
  sessionMaxAgeSeconds?: number;
  /**
   * How long the in-flight flow cookie (state, nonce, verifier) stays valid. Default ten minutes.
   *
   * Short on purpose: it exists to cover one round trip to the provider, and a long-lived one is a
   * replay surface for no benefit.
   */
  flowMaxAgeSeconds?: number;
  /** Whether the cookies carry `Secure`. Defaults to `true` when `baseUrl` is `https:`. */
  secureCookies?: boolean;
  /** Override for tests and private deployments. Defaults to `globalThis.fetch`. */
  fetch?: typeof globalThis.fetch;
  /** Clock override for tests. Defaults to `Date.now`. */
  now?: () => number;
}

/** The resolved configuration: every default applied, every value validated. */
export interface ResolvedConfig {
  baseUrl: string;
  tenant: string;
  clientId: string;
  clientSecret: string | undefined;
  redirectUri: string;
  scope: string;
  sessionSecret: Uint8Array<ArrayBuffer>;
  basePath: string;
  sessionMaxAgeSeconds: number;
  flowMaxAgeSeconds: number;
  secureCookies: boolean;
  fetch: typeof globalThis.fetch;
  now: () => number;
}

/** Validate the options once, at construction, so no handler has to re-check them. */
export function resolveConfig(options: MonacaAuthOptions): ResolvedConfig {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new MonacaAuthError("invalid_config", `baseUrl is not a URL: ${options.baseUrl}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new MonacaAuthError("invalid_config", `baseUrl must be http or https: ${baseUrl}`);
  }
  if (options.tenant.trim() === "") {
    throw new MonacaAuthError("invalid_config", "tenant must not be empty");
  }
  if (options.clientId.trim() === "") {
    throw new MonacaAuthError("invalid_config", "clientId must not be empty");
  }

  // The redirect URI is compared byte-for-byte against what was registered, so it is validated as
  // an absolute URL here rather than being repaired later.
  let redirect: URL;
  try {
    redirect = new URL(options.redirectUri);
  } catch {
    throw new MonacaAuthError(
      "invalid_config",
      `redirectUri must be absolute: ${options.redirectUri}`,
    );
  }
  if (redirect.protocol !== "http:" && redirect.protocol !== "https:") {
    throw new MonacaAuthError("invalid_config", `redirectUri must be http or https`);
  }

  const secret = new TextEncoder().encode(options.sessionSecret);
  if (secret.byteLength < 32) {
    throw new MonacaAuthError(
      "invalid_config",
      `sessionSecret must be at least 32 bytes (got ${secret.byteLength}); ` +
        "generate one with `openssl rand -base64 48`",
    );
  }

  // `openid` is not optional: the adapter verifies an id token, and a request without it returns
  // an access token only, which would leave the session with nothing to authenticate.
  const requested = (options.scope ?? "openid profile email").split(/\s+/).filter(Boolean);
  const scope = requested.includes("openid") ? requested : ["openid", ...requested];

  const basePath = normaliseBasePath(options.basePath ?? "/auth");

  return {
    baseUrl,
    tenant: options.tenant,
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    redirectUri: options.redirectUri,
    scope: scope.join(" "),
    sessionSecret: secret,
    basePath,
    sessionMaxAgeSeconds: positive(options.sessionMaxAgeSeconds ?? 3600, "sessionMaxAgeSeconds"),
    flowMaxAgeSeconds: positive(options.flowMaxAgeSeconds ?? 600, "flowMaxAgeSeconds"),
    secureCookies: options.secureCookies ?? parsed.protocol === "https:",
    fetch: options.fetch ?? globalThis.fetch,
    now: options.now ?? Date.now,
  };
}

/** `/auth/` and `auth` both become `/auth`; `/` stays `/`. */
export function normaliseBasePath(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (trimmed === "") return "";
  return trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
}

function positive(value: number, name: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new MonacaAuthError("invalid_config", `${name} must be a positive number`);
  }
  return Math.floor(value);
}

/** The provider endpoints, derived from the tenant slug rather than hard-coded per deployment. */
export interface Endpoints {
  issuer: string;
  discovery: string;
  jwks: string;
  authorize: string;
  token: string;
}

export function endpointsFor(config: ResolvedConfig): Endpoints {
  const issuer = `${config.baseUrl}/t/${config.tenant}`;
  return {
    issuer,
    discovery: `${issuer}/.well-known/openid-configuration`,
    jwks: `${issuer}/.well-known/jwks.json`,
    authorize: `${issuer}/oauth2/authorize`,
    token: `${issuer}/oauth2/token`,
  };
}
