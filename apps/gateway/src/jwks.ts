/** Tenant-scoped JWKS registry for the native verifier. */
import type { Logger, VerifierSlot } from "@monaca/kernel";
import type { VerifiedToken, VerifyExpectations } from "@monaca/mcp";

export interface CoreVerifier {
  setKeys(issuer: string, jwksJson: string): void;
  /** Remove cached keys when a tenant leaves the active set. Older fallback bindings may omit it. */
  removeKeys?(issuer: string): void;
  verifyAccessToken(token: string, expect: VerifyExpectations): VerifiedToken;
}
interface CoreModule { Verifier?: new (options?: { clockSkewSecs?: number }) => CoreVerifier; }

export async function loadNativeVerifier(clockSkewSecs: number, logger: Logger): Promise<CoreVerifier | undefined> {
  let core: CoreModule;
  try {
    // The native package is an optional platform binding and intentionally loads at runtime.
    core = (await import("@monaca/core")) as CoreModule;
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    if (code === "MONACA_CORE_BINARY_MISSING") {
      logger.warn("native verifier unavailable (no .node binding); MCP guard stays fail-closed 503");
      return undefined;
    }
    throw error;
  }
  if (typeof core.Verifier !== "function") {
    logger.warn("@monaca/core loaded but exposes no Verifier; MCP guard stays fail-closed 503");
    return undefined;
  }
  return new core.Verifier({ clockSkewSecs });
}

export interface ActiveTenant { readonly slug: string; readonly issuer: string; }
export interface JwksSyncerOptions {
  readonly serverUrl: string;
  readonly internalSecret: string;
  readonly refreshSecs: number;
  readonly verifier: CoreVerifier;
  readonly slot: VerifierSlot;
  readonly logger: Logger;
  readonly onTenantsChanged?: (tenants: readonly ActiveTenant[]) => void;
}
export interface JwksSyncer {
  syncOnce(): Promise<boolean>;
  start(): void;
  stop(): void;
  readonly issuers: ReadonlySet<string>;
}

/** Selects a key set from the token issuer, but leaves signature/claim validation to native code. */
class RegistryVerifier implements CoreVerifier {
  private readonly known = new Set<string>();
  constructor(private readonly native: CoreVerifier) {}
  setKnownIssuers(issuers: Iterable<string>): void {
    this.known.clear();
    for (const issuer of issuers) this.known.add(issuer);
  }
  setKeys(issuer: string, jwksJson: string): void { this.native.setKeys(issuer, jwksJson); }
  removeKeys(issuer: string): void { this.native.removeKeys?.(issuer); }
  verifyAccessToken(token: string, expect: VerifyExpectations): VerifiedToken {
    const issuer = readIssuer(token);
    if (issuer === undefined || !this.known.has(issuer)) {
      const error = new Error("token issuer is not an active tenant");
      (error as { code?: string }).code = "MONACA_TOKEN_ISSUER_UNKNOWN";
      throw error;
    }
    return this.native.verifyAccessToken(token, { ...expect, issuer });
  }
}

function readIssuer(token: string): string | undefined {
  try {
    const part = token.split(".")[1];
    if (part === undefined) return undefined;
    const value = JSON.parse(new TextDecoder().decode(base64UrlDecode(part))) as { iss?: unknown };
    return typeof value.iss === "string" && value.iss !== "" ? value.iss : undefined;
  } catch { return undefined; }
}
function base64UrlDecode(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function parseActiveTenants(value: unknown): ActiveTenant[] {
  let rows: unknown;
  if (Array.isArray(value)) rows = value;
  else if (typeof value === "object" && value !== null && "tenants" in value) rows = value.tenants;
  if (!Array.isArray(rows)) throw new Error("active tenant metadata is malformed");
  return rows.map((row) => {
    if (typeof row !== "object" || row === null) throw new Error("active tenant metadata is malformed");
    const record = row as Record<string, unknown>;
    const slug = record.slug;
    const issuer = record.issuer;
    if (typeof slug !== "string" || slug === "" || typeof issuer !== "string" || issuer === "") {
      throw new Error("active tenant metadata is malformed");
    }
    return { slug, issuer };
  });
}

export function createJwksSyncer(options: JwksSyncerOptions): JwksSyncer {
  const { serverUrl, internalSecret, refreshSecs, verifier, slot, logger, onTenantsChanged } = options;
  const registry = new RegistryVerifier(verifier);
  const statuses = new Map<string, { tenant: ActiveTenant; loaded: boolean }>();
  let installed = false;
  let timer: ReturnType<typeof setInterval> | undefined;

  async function load(tenant: ActiveTenant): Promise<void> {
    try {
      const response = await fetch(`${serverUrl}/internal/tenants/${encodeURIComponent(tenant.slug)}/jwks`, {
        headers: { accept: "application/json", "x-monaca-internal-secret": internalSecret },
        signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const body = await response.json() as { keys?: unknown };
      verifier.setKeys(tenant.issuer, JSON.stringify(body.keys === undefined ? body : { keys: body.keys }));
      statuses.set(tenant.issuer, { tenant, loaded: true });
      logger.info("tenant jwks loaded", { issuer: tenant.issuer, keys: Array.isArray(body.keys) ? body.keys.length : 0 });
    } catch (error) {
      if (!statuses.get(tenant.issuer)?.loaded) statuses.set(tenant.issuer, { tenant, loaded: false });
      logger.warn("jwks sync error", { issuer: tenant.issuer, error: error instanceof Error ? error.message : String(error) });
    }
  }

  async function syncOnce(): Promise<boolean> {
    try {
      const response = await fetch(`${serverUrl}/internal/tenants`, {
        headers: { accept: "application/json", "x-monaca-internal-secret": internalSecret },
        signal: AbortSignal.timeout(10_000),
      });
      if (!response.ok) {
        logger.warn("active tenant metadata sync failed", { status: response.status });
        return installed;
      }
      const tenants = parseActiveTenants(await response.json());
      const active = new Set(tenants.map((tenant) => tenant.issuer));
      for (const [issuer] of statuses) {
        if (!active.has(issuer)) {
          // An empty JWKS is an invalid key document. Removing the cache entry is a distinct
          // operation, and the registry below also prevents tokens from the retired issuer from
          // reaching the native verifier. The optional call keeps old wasm artifacts safe while
          // they are being replaced by a binding that exposes removeKeys.
          try {
            verifier.removeKeys?.(issuer);
          } catch (error) {
            // A single stale native cache entry must not prevent the rest of the active set from
            // syncing. The registry below still removes the issuer from the verification allowlist.
            logger.warn("jwks retired issuer cleanup failed", {
              issuer,
              error: error instanceof Error ? error.message : String(error),
            });
          }
          statuses.delete(issuer);
        }
      }
      for (const tenant of tenants) await load(tenant);
      registry.setKnownIssuers([...statuses].filter(([, status]) => status.loaded).map(([issuer]) => issuer));
      if (!installed && [...statuses.values()].some((status) => status.loaded)) {
        slot.set(registry);
        installed = true;
        logger.info("native verifier installed", { issuers: [...statuses.keys()] });
      }
      onTenantsChanged?.(tenants);
      return installed;
    } catch (error) {
      logger.warn("active tenant metadata sync error", { error: error instanceof Error ? error.message : String(error) });
      return installed;
    }
  }

  return {
    syncOnce,
    get issuers(): ReadonlySet<string> { return new Set([...statuses].filter(([, status]) => status.loaded).map(([issuer]) => issuer)); },
    start(): void { timer ??= setInterval(() => void syncOnce(), Math.max(1, refreshSecs) * 1000).unref(); },
    stop(): void {
      if (timer !== undefined) clearInterval(timer);
      timer = undefined;
    },
  };
}
