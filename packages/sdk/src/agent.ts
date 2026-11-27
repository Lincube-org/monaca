import { SignJWT, type JWK } from "jose";

const CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/** Options for {@link signClientAssertion}. */
export interface SignClientAssertionOptions {
  /** Client or agent identifier (`agt_...` or `cli_...`). Used for `iss` and `sub`. */
  clientId?: string;
  /** Agent identifier (`agt_...`), used as fallback when `clientId` is omitted. */
  agentId?: string;
  /** Exact token endpoint URL, e.g. `${baseUrl}/t/${tenant}/oauth2/token` (becomes `aud`). */
  tokenEndpoint: string;
  /** ES256 private key (`CryptoKey` or private `JWK`). */
  privateKey: CryptoKey | JWK;
  /** Optional JWS protected header `kid`. */
  kid?: string;
  /** Optional `jti` override (default: `crypto.randomUUID()`). */
  jti?: string;
  /** Optional `iat` Unix seconds override (default: `Math.floor(Date.now() / 1000)`). */
  iat?: number;
  /** Optional lifetime in seconds from `iat` (default: `60`). */
  expSeconds?: number;
}

/** Minimal fetch signature compatible with both `globalThis.fetch` and test mocks. */
export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** Options for {@link exchangeAgentToken}. */
export interface ExchangeAgentTokenOptions {
  /** Base origin, e.g. `http://localhost:8080` (used with `tenant` if `tokenEndpoint` is omitted). */
  baseUrl?: string;
  /** Tenant slug, e.g. `demo` (used with `baseUrl` if `tokenEndpoint` is omitted). */
  tenant?: string;
  /** Full token endpoint URL; overrides `${baseUrl}/t/${tenant}/oauth2/token`. */
  tokenEndpoint?: string;
  /** Optional `clientId` (defaults to `agentId`). */
  clientId?: string;
  /** Agent identifier (`agt_...`). */
  agentId: string;
  /** Grant identifier (`grt_...`). */
  grantId: string;
  /** ES256 private key (`CryptoKey` or private `JWK`). */
  privateKey: CryptoKey | JWK;
  /** Optional JWS `kid`. */
  kid?: string;
  /** Optional requested scopes (space-delimited string or string array). */
  scope?: string | readonly string[];
  /** Optional alias for `scope` (`readonly string[]`). */
  scopes?: readonly string[];
  /** Optional RFC 8707 resource indicator URL. */
  resource?: string;
  /** Optional `fetch` implementation override. */
  fetch?: FetchLike;
}

/** Token response returned by {@link exchangeAgentToken}. */
export interface AgentTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  scope: string[];
  [key: string]: unknown;
}

/** Error thrown when {@link exchangeAgentToken} receives a non-2xx HTTP response. */
export class MonacaAgentTokenError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly body: unknown;

  constructor(message: string, status: number, code: string | undefined, body: unknown) {
    super(message);
    this.name = "MonacaAgentTokenError";
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

/**
 * Sign an RFC 7523 `private_key_jwt` ES256 client assertion for Monaca's token endpoint.
 */
export async function signClientAssertion(options: SignClientAssertionOptions): Promise<string> {
  const subject = (options.clientId ?? options.agentId)?.trim();
  if (!subject) {
    throw new Error("signClientAssertion requires clientId or agentId");
  }
  const tokenEndpoint = options.tokenEndpoint.trim();
  if (!tokenEndpoint) {
    throw new Error("signClientAssertion requires tokenEndpoint");
  }

  const iat = options.iat ?? Math.floor(Date.now() / 1000);
  const exp = iat + (options.expSeconds ?? 60);
  const jti = options.jti ?? crypto.randomUUID();
  const header = options.kid
    ? ({ alg: "ES256", typ: "JWT", kid: options.kid } as const)
    : ({ alg: "ES256", typ: "JWT" } as const);

  return new SignJWT({})
    .setProtectedHeader(header)
    .setIssuer(subject)
    .setSubject(subject)
    .setAudience(tokenEndpoint)
    .setJti(jti)
    .setIssuedAt(iat)
    .setExpirationTime(exp)
    .sign(options.privateKey);
}

/**
 * Exchange an agent's signed `private_key_jwt` assertion and a `monaca_grant` for a delegated
 * access token at Monaca's `/oauth2/token` endpoint.
 */
export async function exchangeAgentToken(
  options: ExchangeAgentTokenOptions,
): Promise<AgentTokenResponse> {
  const tokenEndpoint =
    options.tokenEndpoint?.trim() ||
    (options.baseUrl && options.tenant
      ? `${options.baseUrl.replace(/\/+$/, "")}/t/${encodeURIComponent(options.tenant)}/oauth2/token`
      : "");
  if (!tokenEndpoint) {
    throw new Error("exchangeAgentToken requires tokenEndpoint or both baseUrl and tenant");
  }

  const agentId = options.agentId.trim();
  if (!agentId) {
    throw new Error("exchangeAgentToken requires agentId");
  }
  const grantId = options.grantId.trim();
  if (!grantId) {
    throw new Error("exchangeAgentToken requires grantId");
  }
  const clientId = (options.clientId ?? agentId).trim();

  const assertion = await signClientAssertion({
    clientId,
    agentId,
    tokenEndpoint,
    privateKey: options.privateKey,
    ...(options.kid !== undefined ? { kid: options.kid } : {}),
  });

  const normalizedScopes = normalizeScopes(options.scope, options.scopes);
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_assertion_type: CLIENT_ASSERTION_TYPE,
    client_assertion: assertion,
    authorization_details: JSON.stringify([{ type: "monaca_grant", grant_id: grantId }]),
  });
  if (normalizedScopes.length > 0) {
    form.set("scope", normalizedScopes.join(" "));
  }
  if (options.resource !== undefined && options.resource.trim().length > 0) {
    form.set("resource", options.resource.trim());
  }

  const fetchImpl: FetchLike =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const response = await fetchImpl(tokenEndpoint, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  const rawText = await response.text();
  let parsed: unknown = undefined;
  if (rawText.length > 0) {
    try {
      parsed = JSON.parse(rawText) as unknown;
    } catch {
      parsed = rawText;
    }
  }

  if (!response.ok) {
    throw buildTokenError(response.status, parsed, rawText);
  }

  if (typeof parsed !== "object" || parsed === null) {
    throw new MonacaAgentTokenError(
      `exchangeAgentToken received unexpected response (${response.status})`,
      response.status,
      undefined,
      parsed,
    );
  }
  return parsed as AgentTokenResponse;
}

function normalizeScopes(
  scope?: string | readonly string[],
  scopes?: readonly string[],
): string[] {
  const source = scope !== undefined ? scope : scopes;
  if (source === undefined) {
    return [];
  }
  if (typeof source === "string") {
    return source
      .trim()
      .split(/\s+/)
      .filter((item) => item.length > 0);
  }
  return source.map((item) => item.trim()).filter((item) => item.length > 0);
}

function buildTokenError(status: number, body: unknown, rawText: string): MonacaAgentTokenError {
  if (typeof body === "object" && body !== null) {
    const record = body as Record<string, unknown>;
    const monacaCode =
      typeof record.monaca_error_code === "string" ? record.monaca_error_code : undefined;
    const oauthError = typeof record.error === "string" ? record.error : undefined;
    const code = monacaCode ?? oauthError;
    const detail =
      (typeof record.detail === "string" && record.detail) ||
      (typeof record.error_description === "string" && record.error_description) ||
      (typeof record.title === "string" && record.title) ||
      undefined;

    if (code && detail) {
      return new MonacaAgentTokenError(`${code}: ${detail}`, status, code, body);
    }
    if (code) {
      return new MonacaAgentTokenError(`${code} (HTTP ${status})`, status, code, body);
    }
    if (detail) {
      return new MonacaAgentTokenError(`HTTP ${status}: ${detail}`, status, undefined, body);
    }
  }
  const suffix = rawText ? `: ${rawText}` : "";
  return new MonacaAgentTokenError(`HTTP ${status}${suffix}`, status, undefined, body);
}
