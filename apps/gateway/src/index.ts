/**
 * `@monaca/gateway` — the Hono-on-Bun gateway: module host, console BFF, JWKS sync, dev proxy
 * (contract §9, architecture §6).
 *
 * `createGateway()` is the library surface: it resolves configuration, wires the kernel (with
 * the demo MCP module mounted at `MONACA_MCP_DEMO_MOUNT`), registers the BFF and `/healthz`,
 * and returns a handle whose `listen()` boots the kernel, installs the native verifier after
 * the first JWKS sync, registers the dev proxy **last** (route order is part of the contract)
 * and serves on `MONACA_GATEWAY_ADDR`. `main.ts` is the thin runnable entry on top of it.
 *
 * Failure posture: before the first JWKS sync the kernel's verifier slot holds the kernel's
 * fail-closed "unavailable" verifier, so `/mcp/demo` answers 503 rather than letting anything
 * through unverified. A missing native binary (`MONACA_CORE_BINARY_MISSING`) keeps that
 * posture by design.
 */
import { Hono } from "hono";
import {
  createKernel,
  createLogger,
  parseLogLevel,
  type EnvLike,
  type Kernel,
  type ModuleManifest,
} from "@monaca/kernel";
import { getConnInfo } from "hono/bun";
import { RevocationLog, streamRevocations, type ToolAuditSink } from "@monaca/mcp";
import { createHttpAuditSink } from "./audit.ts";
import { registerBffRoutes } from "./bff.ts";
import { resolveGatewayConfig, type GatewayConfig } from "./config.ts";
import { createJwksSyncer, loadNativeVerifier, type ActiveTenant, type JwksSyncer } from "./jwks.ts";
import { forward, isSafeProxyPath } from "./proxy.ts";
import { PostgresSessionStore, SessionStore, type SessionStorage } from "./sessions.ts";
import { registerStaticRoutes } from "./static.ts";
import { modules } from "./modules.ts";
import { createModuleDb, type ModuleDbHandle } from "./module-db.ts";
import { ModuleHost } from "./module-host.ts";

export interface GatewayOptions {
  /** Environment source; defaults to `process.env`. */
  readonly env?: EnvLike;
  /** Root Hono app; a fresh one is created when omitted. */
  readonly app?: Hono;
  /** Declarative worker manifests. Implementations are never imported by the gateway. */
  readonly modules?: readonly ModuleManifest[];
  /** Audit sink override (tests); the default POSTs to the server's `/internal/audit`. */
  readonly auditSink?: ToolAuditSink;
  /** Set to `false` to skip the native verifier and the JWKS sync loop (tests). */
  readonly jwksSync?: boolean;
}

export interface Gateway {
  readonly app: Hono;
  readonly kernel: Kernel;
  readonly config: GatewayConfig;
  readonly sessions: SessionStorage;
  /** Boots the kernel, installs the verifier, registers the dev proxy, and starts serving. */
  listen(): Promise<{ hostname: string; port: number }>;
  /** Stops the refresh timer, the sweeper, the server and the kernel, in that order. */
  close(): Promise<void>;
}

export function createGateway(options: GatewayOptions = {}): Gateway {
  const config = resolveGatewayConfig(options.env ?? process.env);
  const moduleDb: ModuleDbHandle | undefined =
    config.moduleDatabaseUrl === undefined
      ? undefined
      : createModuleDb({
          template: config.moduleDatabaseUrl,
          controlDatabase: config.controlDbName,
          poolSize: config.moduleDbPoolSize,
          poolCache: config.moduleDbPoolCache,
          metadataTtlMs: config.moduleDbMetadataTtlSecs * 1_000,
        });
  const logger = createLogger({
    level: parseLogLevel(config.raw.get("MONACA_LOG_LEVEL")),
    format: config.raw.get("MONACA_LOG_FORMAT") === "json" ? "json" : "pretty",
    bindings: { service: "monaca-gateway" },
  });

  const app = options.app ?? new Hono();
  const kernel = createKernel({
    app,
    config: config.raw,
    logger,
    mountOverrides: { "mcp-demo": config.mcpDemoMount },
    db: moduleDb,
  });

  const auditSink = options.auditSink ?? createHttpAuditSink({ config });
  const sessions: SessionStorage = config.env === "prod"
    ? new PostgresSessionStore({ url: config.gatewayDatabaseUrl!, key: config.gatewaySessionKey!, sessionTtlSecs: config.sessionTtlSecs })
    : new SessionStore(config.sessionTtlSecs);
  // The guard's local revocation set is owned by the host, not by worker code.
  const revocationLogs = new Map<string, RevocationLog>();
  const revocationPruner = setInterval(() => {
    for (const log of revocationLogs.values()) log.prune();
  }, 60_000);
  revocationPruner.unref?.();
  const revocations = {
    isRevoked(query: { grantId?: string; jti: string }): boolean {
      for (const log of revocationLogs.values()) if (log.isRevoked(query)) return true;
      return false;
    },
  };
  const host = new ModuleHost({
    app,
    manifests: (options.modules ?? modules).map((manifest) => manifest.name === "mcp-demo"
      ? { ...manifest, mountPath: config.mcpDemoMount }
      : manifest),
    config: config.raw,
    logger,
    verifier: kernel.verifier,
    db: moduleDb,
    auditSink,
    revocations,
    replayStore: moduleDb?.replayStore,
  });
  const revocationStreams = new Map<string, { abort: AbortController; loop: Promise<void> }>();

  function syncRevocationStreams(tenants: readonly ActiveTenant[]): void {
    if (config.internalSecret === "") return;
    const active = new Set(tenants.map((tenant) => tenant.issuer));
    for (const [issuer, stream] of revocationStreams) {
      if (!active.has(issuer)) {
        stream.abort.abort();
        revocationStreams.delete(issuer);
        revocationLogs.delete(issuer);
      }
    }
    for (const tenant of tenants) {
      if (revocationStreams.has(tenant.issuer)) continue;
      const abort = new AbortController();
      const log = new RevocationLog();
      revocationLogs.set(tenant.issuer, log);
      const loop = streamRevocations({
        url: `${config.serverUrl}/internal/tenants/${encodeURIComponent(tenant.slug)}/revocations`,
        secret: config.internalSecret,
        log,
        signal: abort.signal,
        onReconnect: (info) => logger.warn("revocation stream reconnecting", {
          issuer: tenant.issuer,
          attempt: info.attempt,
          error: info.error instanceof Error ? info.error.message : undefined,
        }),
      }).catch((error: unknown) => {
        if (!abort.signal.aborted) logger.error("revocation stream stopped", {
          issuer: tenant.issuer,
          error: error instanceof Error ? error.message : String(error),
        });
      });
      revocationStreams.set(tenant.issuer, { abort, loop });
    }
  }

  // Liveness and readiness first, then the BFF; module routes mount during boot; the dev proxy goes last.
  app.get("/healthz", (c) => c.json({ status: "ok", service: "monaca-gateway" }));
  app.all("/readyz", (c) => {
    if (c.req.method !== "GET" && c.req.method !== "HEAD") {
      return c.text("Method Not Allowed", 405, { Allow: "GET, HEAD" });
    }
    return forward(c.req.raw, new URL("/readyz", config.serverUrl));
  });
  registerBffRoutes(app, { config, sessions, logger });

  let server: ReturnType<typeof Bun.serve> | undefined;
  let syncer: JwksSyncer | undefined;
  let listening = false;

  return {
    app,
    kernel,
    config,
    sessions,

    async listen(): Promise<{ hostname: string; port: number }> {
      if (listening) return { hostname: config.hostname, port: config.port };
      if (config.env === "prod") await (sessions as PostgresSessionStore).ready();
      await kernel.boot();
      await host.start();

      if (options.jwksSync !== false) {
        const native = await loadNativeVerifier(config.clockSkewSecs, logger);
        if (native !== undefined) {
          syncer = createJwksSyncer({
            serverUrl: config.serverUrl,
            internalSecret: config.internalSecret,
            refreshSecs: config.jwksRefreshSecs,
            verifier: native,
            slot: kernel.verifier,
            logger,
            onTenantsChanged: syncRevocationStreams,
          });
          // Best effort: a server that is not up yet leaves the guard fail-closed, and the
          // refresh loop keeps retrying until a sync succeeds.
          await syncer.syncOnce();
          syncer.start();
        }
      }

      // Revocation streams are started by the tenant metadata callback above. This keeps one
      // independent cursor/abort handle per active tenant and removes streams on deactivation.

      if (config.devProxy) {
        // The dev proxy is registered last on purpose (§9): the module routes mounted by the
        // boot above — including `/.well-known/oauth-protected-resource/mcp/demo` — must win
        // over the prefix wildcards. `/internal/*` is never proxied: no prefix claims it.
        const target = new URL(config.serverUrl);
        for (const prefix of ["/t", "/v1", "/.well-known"]) {
          app.all(`${prefix}/*`, (c) => {
            const incoming = new URL(c.req.url);
            if (!isSafeProxyPath(incoming.pathname) ||
                (incoming.pathname !== prefix && !incoming.pathname.startsWith(`${prefix}/`))) {
              return c.notFound();
            }
            const upstream = new URL(`${incoming.pathname}${incoming.search}`, target);
            // Append the peer this gateway saw. The server trusts the header only when the
            // immediate peer is in MONACA_TRUSTED_PROXY_CIDRS and reads the rightmost untrusted
            // hop, so a client-supplied prefix cannot choose its bucket.
            const peer = getConnInfo(c).remote.address;
            const forwarded = c.req.header("x-forwarded-for");
            const chain = [forwarded, peer].filter((value) => value !== undefined && value !== "").join(", ");
            return forward(c.req.raw, upstream, {
              // This is a transparent proxy for the browser's own session: `/t/*` sets and reads
              // `monaca_session`, so dropping the cookie would break every signed-in flow that
              // travels through the public origin.
              forwardCookie: true,
              extraHeaders: chain === "" ? undefined : { "x-forwarded-for": chain },
            });
          });
        }
        logger.info("dev proxy enabled", { prefixes: ["/t/*", "/v1/*", "/.well-known/*"], target: config.serverUrl });
      }

      // ADR 0019: the two browser surfaces share the public origin when a deployment provides
      // their build output. Unset roots keep the dev/external-hosting behaviour.
      registerStaticRoutes(app, { consoleRoot: config.consoleRoot, authUiRoot: config.authUiRoot });

      sessions.startSweep();
      server = Bun.serve({
        fetch: app.fetch,
        hostname: config.hostname,
        port: config.port,
        maxRequestBodySize: 2 * 1024 * 1024,
      });
      listening = true;
      logger.info("gateway listening", {
        url: `http://${config.hostname}:${config.port}`,
        env: config.env,
        modules: kernel.order.join(","),
      });
      return { hostname: config.hostname, port: config.port };
    },

    async close(): Promise<void> {
      syncer?.stop();
      syncer = undefined;
      const streams = [...revocationStreams.values()];
      for (const stream of streams) stream.abort.abort();
      await Promise.all(streams.map((stream) => stream.loop.catch(() => undefined)));
      revocationStreams.clear();
      revocationLogs.clear();
      clearInterval(revocationPruner);
      sessions.stopSweep();
      server?.stop(true);
      server = undefined;
      listening = false;
      await host.stop();
      await kernel.stop();
      await moduleDb?.close();
      if (sessions instanceof PostgresSessionStore) await sessions.close();
      logger.info("gateway stopped");
    },
  };
}

export { resolveGatewayConfig, type GatewayConfig } from "./config.ts";
export { PostgresSessionStore, SessionStore, type SessionStorage } from "./sessions.ts";
export { buildToolAuditEvent, createHttpAuditSink, type AuditEvent } from "./audit.ts";
