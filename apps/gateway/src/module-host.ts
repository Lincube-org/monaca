import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { Context } from "hono";
import { createHash } from "node:crypto";
import {
  CAPABILITY_TTL_SECONDS,
  MODULE_CAPABILITY_HEADER,
  verifyModuleCapability,
  type ModuleCapability,
  type Config,
  type Logger,
  type ModuleDb,
  type ModuleDbRequest,
  type ModuleDbResult,
  type ModuleManifest,
  type VerifierSlot,
} from "@monaca/kernel";
import { CedarToolPolicy, MCP_GUARD_KEY, findToolCalls, resourceGuard, type RevocationLookup, type ToolAuditSink } from "@monaca/mcp";
import { MemoryModuleCapabilityReplayStore, type ModuleCapabilityReplayStore } from "./module-capability-replay.ts";
import { loadModuleSigningKey, signModuleCapability, type ModuleSigningKey } from "./module-signing.ts";
import { isSafeProxyPath, upstreamHeaders } from "./proxy.ts";

const COLUMN_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;
const TOOL_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isModuleDbValue(value: unknown): value is string | number | boolean | null {
  return value === null || typeof value === "string" || typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value));
}

function compareColumns([left]: [string, unknown], [right]: [string, unknown]): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

function moduleDbRequestHash(request: ModuleDbRequest): string {
  const canonical = {
    module: request.module,
    tool: request.tool,
    scope: request.scope.kind === "tenant"
      ? { kind: request.scope.kind, tenantId: request.scope.tenantId }
      : { kind: request.scope.kind, tenantId: request.scope.tenantId, orgId: request.scope.orgId },
    operation: request.operation,
    table: request.table,
    ...(request.columns === undefined ? {} : { columns: [...request.columns] }),
    ...(request.limit === undefined ? {} : { limit: request.limit }),
    ...(request.filters === undefined ? {} : { filters: Object.fromEntries(Object.entries(request.filters).sort(compareColumns)) }),
    ...(request.values === undefined ? {} : { values: Object.fromEntries(Object.entries(request.values).sort(compareColumns)) }),
  };
  return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function databaseRequestForToolCall(
  manifest: ModuleManifest,
  capability: Pick<ModuleCapability, "module" | "tenant_id" | "org_id">,
  call: { readonly name: string | undefined; readonly arguments: unknown },
): ModuleDbRequest | undefined {
  if (call.name === undefined) return undefined;
  const permission = manifest.databasePermissions?.find((entry) => entry.tool === call.name);
  if (permission === undefined) return undefined;
  const args = isRecord(call.arguments) ? call.arguments : {};
  const filters: Record<string, string | number | boolean | null> = {};
  const values: Record<string, string | number | boolean | null> = {};
  for (const [column, argument] of Object.entries(permission.filterArguments ?? {})) {
    const value = args[argument];
    if (!isModuleDbValue(value)) throw new Error(`tool ${call.name} is missing a valid ${argument} argument`);
    filters[column] = value;
  }
  for (const [column, argument] of Object.entries(permission.valueArguments ?? {})) {
    const value = args[argument];
    if (!isModuleDbValue(value)) throw new Error(`tool ${call.name} is missing a valid ${argument} argument`);
    values[column] = value;
  }
  return {
    module: capability.module,
    tool: call.name,
    scope: permission.scope === "tenant"
      ? { kind: "tenant", tenantId: capability.tenant_id }
      : { kind: "org", tenantId: capability.tenant_id, orgId: capability.org_id },
    operation: permission.operation,
    table: permission.table,
    ...(permission.operation === "select" && permission.maxRows !== undefined
      ? { limit: permission.maxRows }
      : {}),
    ...(permission.columns === undefined ? {} : { columns: permission.columns }),
    ...(Object.keys(filters).length === 0 ? {} : { filters }),
    ...(Object.keys(values).length === 0 ? {} : { values }),
  };
}

export function assertStructuredDbRequest(
  value: unknown,
  manifest: ModuleManifest,
  capability: ModuleCapability,
): asserts value is ModuleDbRequest {
  if (!isRecord(value) || !isRecord(value.scope)) throw new Error("invalid module database request");
  if (value.scope.kind !== "tenant" && value.scope.kind !== "org") throw new Error("invalid module database scope");
  if (typeof value.tool !== "string" || !TOOL_PATTERN.test(value.tool)) throw new Error("invalid module tool name");
  if (typeof value.table !== "string" || !COLUMN_PATTERN.test(value.table) || !value.table.startsWith(manifest.tablePrefix)) throw new Error("module table is outside manifest prefix");
  if (typeof value.operation !== "string" || !["select", "insert", "update", "delete"].includes(value.operation)) throw new Error("unsupported module database operation");
  if (value.operation === "select" && (typeof value.limit !== "number" || !Number.isSafeInteger(value.limit) || value.limit < 1 || value.limit > 1000)) {
    throw new Error("module select limit must be an integer between 1 and 1000");
  }
  if (value.operation !== "select" && value.limit !== undefined) throw new Error("only select operations may set a row limit");
  if (value.columns !== undefined && (!Array.isArray(value.columns) || value.columns.some((column) => typeof column !== "string" || !COLUMN_PATTERN.test(column)))) {
    throw new Error("invalid module database columns");
  }
  for (const record of [value.filters, value.values]) {
    if (record === undefined) continue;
    if (!isRecord(record)) throw new Error("invalid module database values");
    for (const [column, field] of Object.entries(record)) {
      if (!COLUMN_PATTERN.test(column) || !isModuleDbValue(field)) throw new Error("invalid module database value");
    }
  }
  const request = value as unknown as ModuleDbRequest;
  if (request.module !== manifest.name || capability.module !== manifest.name) throw new Error("module database scope mismatch");
  if (request.scope.tenantId !== capability.tenant_id || (request.scope.kind === "org" && request.scope.orgId !== capability.org_id)) throw new Error("module database identity mismatch");
  const permission = manifest.databasePermissions?.find((entry) =>
    entry.tool === request.tool && entry.table === request.table && entry.scope === request.scope.kind &&
    entry.operation === request.operation && entry.requiredScopes.length > 0 &&
    (request.operation !== "select" || (entry.maxRows !== undefined && request.limit !== undefined && request.limit <= entry.maxRows)) &&
    entry.requiredScopes.every((scope) => capability.scopes.includes(scope)),
  );
  if (permission !== undefined && JSON.stringify(request.columns ?? []) !== JSON.stringify(permission.columns ?? [])) {
    throw new Error("module database columns denied");
  }
  if (permission !== undefined && moduleDbRequestHash(request) !== capability.request_hash) {
    throw new Error("module database request does not match its capability");
  }
  const granted = permission !== undefined && capability.request_hash !== undefined;
  if (!granted) throw new Error("module database scope denied");
}

export class ModuleDbBroker {
  constructor(private readonly manifests: ReadonlyMap<string, ModuleManifest>, private readonly db: ModuleDb) {}

  async execute(request: ModuleDbRequest, capability: ModuleCapability): Promise<ModuleDbResult> {
    const manifest = this.manifests.get(request.module);
    if (manifest === undefined) throw new Error("unknown module");
    assertStructuredDbRequest(request, manifest, capability);
    if (this.db.request === undefined) throw new Error("structured module database is unavailable");
    return this.db.request(request);
  }
}

interface WorkerProcess {
  readonly url: string;
  readonly key: ModuleSigningKey;
}

export interface ModuleHostOptions {
  readonly app: Hono;
  readonly manifests: readonly ModuleManifest[];
  readonly config: Config;
  readonly logger: Logger;
  readonly verifier: VerifierSlot;
  readonly db?: ModuleDb;
  readonly auditSink?: ToolAuditSink;
  readonly revocations?: RevocationLookup;
  readonly replayStore?: ModuleCapabilityReplayStore;
}

/** Hosts declarative manifests and proxies to isolated workers; no module implementation is imported. */
export class ModuleHost {
  readonly #options: ModuleHostOptions;
  readonly #manifests: ReadonlyMap<string, ModuleManifest>;
  readonly #workers = new Map<string, WorkerProcess>();
  readonly #broker: ModuleDbBroker | undefined;
  readonly #replays: ModuleCapabilityReplayStore;

  constructor(options: ModuleHostOptions) {
    this.#options = options;
    this.#manifests = new Map(options.manifests.map((manifest) => [manifest.name, manifest]));
    this.#broker = options.db === undefined ? undefined : new ModuleDbBroker(this.#manifests, options.db);
    this.#replays = options.replayStore ?? new MemoryModuleCapabilityReplayStore();
  }

  async start(): Promise<void> {
    if (this.#options.config.getOr("MONACA_ENV", "dev") === "prod") {
      if (this.#options.manifests.length > 0 && this.#options.replayStore === undefined) {
        throw new Error("shared module capability replay store is required in production");
      }
      for (const manifest of this.#options.manifests) {
        const url = this.workerUrl(manifest);
        if (url === undefined) throw new Error(`module worker boundary is required in production for ${manifest.name}`);
      }
    }
    await this.#replays.ready();
    for (const manifest of this.#options.manifests) {
      const url = this.workerUrl(manifest);
      if (url !== undefined) {
        const variable = `MONACA_MODULE_SIGNING_KEY_${manifest.name.replaceAll("-", "_").toUpperCase()}`;
        const encoded = this.#options.config.get(variable);
        if (encoded === undefined) throw new Error(`${variable}: required for ${manifest.name}`);
        const publicVariable = `MONACA_MODULE_PUBLIC_KEY_${manifest.name.replaceAll("-", "_").toUpperCase()}`;
        const publicKey = this.#options.config.get(publicVariable);
        if (publicKey === undefined) throw new Error(`${publicVariable}: required for ${manifest.name}`);
        let key: ModuleSigningKey;
        try {
          key = await loadModuleSigningKey(encoded, publicKey);
        } catch {
          throw new Error(`${variable} and ${publicVariable}: must be matching Ed25519 PKCS8 and SPKI keys encoded as base64url`);
        }
        this.#workers.set(manifest.name, { url, key });
      }
      this.mount(manifest);
      this.mountBroker(manifest);
    }
  }

  async stop(): Promise<void> {
    this.#workers.clear();
  }

  get broker(): ModuleDbBroker | undefined {
    return this.#broker;
  }

  private workerUrl(manifest: ModuleManifest): string | undefined {
    const key = `MONACA_MODULE_WORKER_URL_${manifest.name.replaceAll("-", "_").toUpperCase()}`;
    return this.#options.config.get(key);
  }

  private audience(manifest: ModuleManifest): string {
    const base = this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080").replace(/\/+$/, "");
    return manifest.name === "mcp-demo"
      ? this.#options.config.getOr("MONACA_MCP_DEMO_RESOURCE", `${base}${manifest.mountPath}`)
      : `${base}${manifest.mountPath}`;
  }

  private metadataUrl(manifest: ModuleManifest): string {
    const base = this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080").replace(/\/+$/, "");
    return `${base}${manifest.rootMetadataPaths?.[0] ?? `/.well-known/oauth-protected-resource${manifest.mountPath}`}`;
  }

  private mount(manifest: ModuleManifest): void {
    const scoped = new Hono();
    scoped.use("*", async (context, next) => {
      const pathname = new URL(context.req.url).pathname;
      if (!isSafeProxyPath(pathname) || pathname !== manifest.mountPath) {
        return context.notFound();
      }
      await next();
    });
    scoped.use("*", bodyLimit({ maxSize: 1_048_576 }));
    if (this.#workers.has(manifest.name)) {
      const auditSink = this.#options.auditSink;
      const scopeMap = manifest.toolScopeMap;
      if (auditSink === undefined || scopeMap === undefined || Object.keys(scopeMap).length === 0) {
        throw new Error(`tool authorization and audit are required for isolated module ${manifest.name}`);
      }
      const policyText = this.#options.config.get(`MONACA_MODULE_CEDAR_POLICY_${manifest.name.replaceAll("-", "_").toUpperCase()}`)
        ?? (manifest.name === "mcp-demo" ? this.#options.config.get("MONACA_MCP_DEMO_CEDAR_POLICY") : undefined);
      const policy = policyText === undefined || policyText === "off" ? undefined : new CedarToolPolicy({ policies: policyText });
      const guard = resourceGuard({
        verifier: this.#options.verifier,
        scopeMap,
        resourceMetadataUrl: this.metadataUrl(manifest),
        expect: { issuer: "", audience: this.audience(manifest) },
        auditSink,
        maxToolCalls: 1,
        ...(this.#options.revocations === undefined ? {} : { revocations: this.#options.revocations }),
        ...(policy === undefined ? {} : { toolPolicies: policy }),
        logger: this.#options.logger,
      });
      scoped.use("*", guard);
    }
    const metadataPath = manifest.rootMetadataPaths?.[0];
    if (metadataPath !== undefined) {
      this.#options.app.get(metadataPath, (context) => context.json({
        resource: this.audience(manifest),
        authorization_servers: [`${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}/t/${this.#options.config.getOr("MONACA_MCP_DEMO_TENANT", "demo")}`],
        scopes_supported: manifest.toolScopes ?? [],
        bearer_methods_supported: ["header"],
      }));
    }
    const handler = async (context: Context): Promise<Response> => {
      const worker = this.#workers.get(manifest.name);
      if (worker !== undefined) return this.forward(context, manifest, worker);
      const metadata = this.metadataUrl(manifest);
      return new Response(null, { status: 401, headers: { "www-authenticate": `Bearer resource_metadata="${metadata}"` } });
    };
    scoped.all("*", handler);
    this.#options.app.route(manifest.mountPath, scoped);
  }

  private mountBroker(manifest: ModuleManifest): void {
    const brokerPath = `/internal/module-broker/${manifest.name}`;
    this.#options.app.post(brokerPath, async (context) => {
      if (this.#broker === undefined) return context.json({ error: "module broker unavailable" }, 503);
      const worker = this.#workers.get(manifest.name);
      if (worker === undefined) return context.json({ error: "module worker unavailable" }, 503);
      let capability: ModuleCapability;
      try {
        capability = await verifyModuleCapability(context.req.header(MODULE_CAPABILITY_HEADER), worker.key.publicKey, {
          expectedModule: manifest.name,
          expectedAudience: this.audience(manifest),
        });
      } catch {
        return context.json({ error: "invalid module capability" }, 403);
      }
      let request: unknown;
      try {
        request = await context.req.json();
      } catch {
        return context.json({ error: "invalid module database request" }, 400);
      }
      try {
        assertStructuredDbRequest(request, manifest, capability);
      } catch {
        return context.json({ error: "module database request denied" }, 403);
      }
      try {
        const consumed = await this.#replays.consume(capability.module, capability.nonce, capability.exp);
        if (!consumed) return context.json({ error: "replayed module capability" }, 403);
      } catch {
        this.#options.logger.error("module capability replay store unavailable", { module: manifest.name });
        return context.json({ error: "module authorization unavailable" }, 503);
      }
      try {
        const result = await this.#broker.execute(request, capability);
        return context.json(result);
      } catch {
        return context.json({ error: "module database request failed" }, 503);
      }
    });
  }

  private async forward(context: Context, manifest: ModuleManifest, worker: WorkerProcess): Promise<Response> {
    const { token, body } = context.get(MCP_GUARD_KEY);
    const audience = this.audience(manifest);
    const now = Math.floor(Date.now() / 1000);
    const calls = findToolCalls(body);
    let databaseRequest: ModuleDbRequest | undefined;
    try {
      const call = calls[0];
      if (call !== undefined) databaseRequest = databaseRequestForToolCall(manifest, {
        module: manifest.name,
        tenant_id: token.tid,
        org_id: token.org,
      }, call);
    } catch {
      return context.json({ error: "invalid module tool arguments" }, 400);
    }
    const capability: ModuleCapability = {
      module: manifest.name,
      tenant_id: token.tid,
      org_id: token.org,
      account_id: token.sub,
      ...(token.act?.sub === undefined ? {} : { agent_id: token.act.sub }),
      aud: audience,
      // Only the scopes needed by the audited tool calls cross the worker boundary.
      scopes: [...new Set(calls.flatMap((call) => {
        const name = call.name ?? "";
        const scopeMap = manifest.toolScopeMap;
        return scopeMap !== undefined && Object.hasOwn(scopeMap, name) ? scopeMap[name] ?? [] : [];
      }))],
      ...(databaseRequest === undefined ? {} : { request_hash: moduleDbRequestHash(databaseRequest) }),
      exp: Math.min(token.exp, now + CAPABILITY_TTL_SECONDS),
      nonce: crypto.randomUUID().replaceAll("-", ""),
    };
    const capabilityHeader = await signModuleCapability(capability, worker.key.privateKey);
    const headers = upstreamHeaders(context.req.raw);
    // Workers receive only the short-lived capability; browser cookies, bearer credentials and
    // internal gateway headers never cross the trust boundary.
    headers.delete("authorization");
    headers.delete("cookie");
    headers.delete("x-monaca-internal-secret");
    headers.delete("dpop");
    headers.delete("x-monaca-identity");
    headers.delete(MODULE_CAPABILITY_HEADER);
    headers.set(MODULE_CAPABILITY_HEADER, capabilityHeader);
    try {
      const incoming = new URL(context.req.url);
      if (!isSafeProxyPath(incoming.pathname) || incoming.pathname !== manifest.mountPath) {
        return context.notFound();
      }
      const response = await fetch(new URL(`${incoming.pathname}${incoming.search}`, worker.url), {
        method: context.req.method,
        headers,
        body: context.req.method === "GET" || context.req.method === "HEAD" ? undefined : context.req.raw.body,
        redirect: "manual",
        duplex: "half",
      });
      const responseHeaders = new Headers(response.headers);
      responseHeaders.delete("set-cookie");
      responseHeaders.delete("clear-site-data");
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
      });
    } catch {
      return context.json({ error: "module worker unavailable" }, 502);
    }
  }
}
