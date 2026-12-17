/**
 * Gateway configuration — every `MONACA_*` variable the gateway reads, resolved once with the
 * contract's dev defaults (docs/contracts/m0.md §2.2) through the kernel's `Config` (an empty
 * string counts as unset, error messages name the variable but never echo its value).
 *
 * The gateway is the single public origin in dev (§2.1): browser-facing values come from
 * `MONACA_PUBLIC_BASE_URL`, and `MONACA_SERVER_URL` is used only for server-to-server hops
 * (token exchange, JWKS sync, `/internal/*`).
 */
import { createConfig, type Config, type EnvLike } from "@monaca/kernel";

export type GatewayEnv = "dev" | "ci" | "prod";

/**
 * The forwarding hop is a **topology switch, not a development convenience**: `/t/*`, `/v1/*` and
 * `/.well-known/*` reach the Rust server only through it, and in the deployed topology nginx sends
 * those prefixes to the gateway, so turning it off in production leaves the public origin with no
 * protocol surface at all.
 *
 * §2.2 used to say `prod` forbids this flag, on the assumption that M1 would move the protocol
 * endpoints to the edge and the gateway would stop being the single origin. That has not happened.
 * The refusal was therefore a "hardening" that took the deployment down the first time it shipped:
 * on 2026-12-09 the host ran `eba6b62`, the gateway crash-looped on startup, and the public origin
 * returned 502 until the previous image was restored. It is withdrawn here, and the restriction
 * moves to the M1 edge split where it can be enforced without removing the only working route.
 */

export interface GatewayConfig {
  readonly raw: Config;
  readonly env: GatewayEnv;
  readonly hostname: string;
  readonly port: number;
  /** Server-to-server hops only: the Rust server's direct address. */
  readonly serverUrl: string;
  /** The single public origin; source of every `iss` and every browser-visible URL. */
  readonly publicBaseUrl: string;
  readonly consoleUrl: string;
  readonly authUiUrl: string;
  /** Static build output for the console; unset means the gateway does not serve it (ADR 0019). */
  readonly consoleRoot: string | undefined;
  /** Static build output for the hosted sign-in/account centre; unset means not served here. */
  readonly authUiRoot: string | undefined;
  /** `MONACA_MODULE_DATABASE_URL`; must contain `{database}`. Unset disables the data plane. */
  readonly moduleDatabaseUrl: string | undefined;
  readonly controlDbName: string;
  readonly moduleDbPoolSize: number;
  readonly moduleDbPoolCache: number;
  readonly moduleDbMetadataTtlSecs: number;
  readonly tenant: string;
  readonly consoleClientId: string;
  readonly consoleClientSecret: string;
  /** The BFF's own callback on the public origin (registered per §5.7). */
  readonly consoleRedirectUri: string;
  /** The console client's registered scope set (§5.7). */
  readonly consoleScopes: string;
  readonly sessionCookieName: string;
  readonly loginCookieName: string;
  readonly sessionTtlSecs: number;
  readonly sessionSecureCookie: boolean;
  /** Shared control-database connection for production BFF sessions (adapter boundary). */
  readonly gatewayDatabaseUrl: string | undefined;
  /** Base64url or hex encoding of exactly 32 bytes; never logged or exposed to routes. */
  readonly gatewaySessionKey: string | undefined;
  readonly internalSecret: string;
  readonly devProxy: boolean;
  readonly jwksRefreshSecs: number;
  readonly clockSkewSecs: number;
  readonly mcpDemoMount: string;
  readonly mcpDemoResource: string;
  readonly mcpDemoTenant: string;
  /** Org slug the demo resource server's audit events are written under (§9 audit sink). */
  readonly mcpDemoOrg: string;
  /** Org slug the console BFF looks the signed-in user up in (§6.2 has no "my orgs" endpoint). */
  readonly bffDefaultOrg: string;
}

/** The console client's registered scopes (§5.7 bootstrap table). */
export const CONSOLE_SCOPES = "openid profile email offline_access monaca:admin";

function parseAddr(raw: string | undefined, fallbackHost: string, fallbackPort: number): { hostname: string; port: number } {
  const value = raw ?? `${fallbackHost}:${fallbackPort}`;
  const separator = value.lastIndexOf(":");
  if (separator === -1) return { hostname: value, port: fallbackPort };
  const hostname = value.slice(0, separator);
  const port = Number(value.slice(separator + 1));
  // Port 0 is allowed: it means "ephemeral", which is how tests bind a scratch server.
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`MONACA_GATEWAY_ADDR: "${value}" does not end in a valid port`);
  }
  return { hostname: hostname === "" ? fallbackHost : hostname, port };
}

function stripTrailingSlash(value: string): string {
  return value.replace(/\/+$/, "");
}

export function resolveGatewayConfig(env: EnvLike): GatewayConfig {
  const raw = createConfig(env);
  const gatewayEnv = raw.getOr("MONACA_ENV", "dev");
  if (gatewayEnv !== "dev" && gatewayEnv !== "ci" && gatewayEnv !== "prod") {
    throw new Error(`MONACA_ENV: must be dev, ci or prod (got "${gatewayEnv}")`);
  }

  const { hostname, port } = parseAddr(raw.get("MONACA_GATEWAY_ADDR"), "127.0.0.1", 8080);
  const publicBaseUrl = stripTrailingSlash(raw.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080"));
  const serverUrl = stripTrailingSlash(raw.getOr("MONACA_SERVER_URL", "http://127.0.0.1:8081"));
  const mcpDemoMount = raw.getOr("MONACA_MCP_DEMO_MOUNT", "/mcp/demo");

  // `__Host-` cookies require Secure + Path=/ and no Domain, so they are a production-only
  // shape; on plain http://localhost the plain name from the env table is used (§9).
  const sessionCookieName =
    gatewayEnv === "prod" ? "__Host-monaca_session" : raw.getOr("MONACA_SESSION_COOKIE_NAME", "monaca_session");
  const loginCookieName = gatewayEnv === "prod" ? "__Host-monaca_login" : "monaca_login";
  const gatewayDatabaseUrl = raw.get("MONACA_GATEWAY_DATABASE_URL");
  const gatewaySessionKey = raw.get("MONACA_GATEWAY_SESSION_KEY");
  if (gatewayEnv === "prod") {
    if (gatewayDatabaseUrl === undefined) throw new Error("MONACA_GATEWAY_DATABASE_URL: required in prod");
    let databaseUrl: URL;
    try { databaseUrl = new URL(gatewayDatabaseUrl); } catch { throw new Error("MONACA_GATEWAY_DATABASE_URL: must be a PostgreSQL URL"); }
    if (databaseUrl.protocol !== "postgres:" && databaseUrl.protocol !== "postgresql:") {
      throw new Error("MONACA_GATEWAY_DATABASE_URL: must be a PostgreSQL URL");
    }
    if (gatewaySessionKey === undefined) throw new Error("MONACA_GATEWAY_SESSION_KEY: required in prod");
    const keyBytes = /^[0-9a-fA-F]{64}$/.test(gatewaySessionKey)
      ? Buffer.from(gatewaySessionKey, "hex")
      : Buffer.from(gatewaySessionKey, "base64url");
    if (keyBytes.length !== 32) throw new Error("MONACA_GATEWAY_SESSION_KEY: must encode exactly 32 bytes");
  }

  return {
    raw,
    env: gatewayEnv,
    hostname,
    port,
    serverUrl,
    publicBaseUrl,
    consoleUrl: stripTrailingSlash(raw.getOr("MONACA_CONSOLE_URL", "http://localhost:5173")),
    authUiUrl: stripTrailingSlash(raw.getOr("MONACA_AUTH_UI_URL", "http://localhost:5174")),
    consoleRoot: raw.get("MONACA_CONSOLE_ROOT"),
    authUiRoot: raw.get("MONACA_AUTH_UI_ROOT"),
    moduleDatabaseUrl: raw.get("MONACA_MODULE_DATABASE_URL"),
    controlDbName: raw.getOr("MONACA_CONTROL_DB_NAME", "monaca_control"),
    moduleDbPoolSize: raw.int("MONACA_MODULE_DB_POOL_SIZE", 3),
    moduleDbPoolCache: raw.int("MONACA_MODULE_DB_POOL_CACHE", 16),
    moduleDbMetadataTtlSecs: raw.int("MONACA_MODULE_DB_METADATA_TTL_SECS", 60),
    tenant: raw.getOr("MONACA_CONSOLE_TENANT", "demo"),
    consoleClientId: raw.getOr("MONACA_CONSOLE_CLIENT_ID", "monaca-console"),
    consoleClientSecret: raw.get("MONACA_CONSOLE_CLIENT_SECRET") ?? "",
    consoleRedirectUri: raw.getOr("MONACA_CONSOLE_REDIRECT_URI", `${publicBaseUrl}/bff/callback`),
    consoleScopes: CONSOLE_SCOPES,
    sessionCookieName,
    loginCookieName,
    sessionTtlSecs: raw.int("MONACA_SESSION_TTL_SECS", 28_800),
    sessionSecureCookie: gatewayEnv === "prod",
    gatewayDatabaseUrl,
    gatewaySessionKey,
    internalSecret: raw.get("MONACA_INTERNAL_SECRET") ?? "",
    devProxy: raw.bool("MONACA_DEV_PROXY", false),
    jwksRefreshSecs: raw.int("MONACA_JWKS_REFRESH_SECS", 300),
    clockSkewSecs: raw.int("MONACA_CLOCK_SKEW_SECS", 60),
    mcpDemoMount,
    mcpDemoResource: raw.getOr("MONACA_MCP_DEMO_RESOURCE", `${publicBaseUrl}${mcpDemoMount}`),
    mcpDemoTenant: raw.getOr("MONACA_MCP_DEMO_TENANT", "demo"),
    mcpDemoOrg: raw.getOr("MONACA_MCP_DEMO_ORG", "acme"),
    bffDefaultOrg: raw.getOr("MONACA_BFF_DEFAULT_ORG", "acme"),
  };
}
