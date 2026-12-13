import { Hono } from "hono";
import type { Context } from "hono";
import type {
  Config,
  Logger,
  ModuleDb,
  ModuleDbRequest,
  ModuleDbResult,
  ModuleManifest,
  VerifierSlot,
} from "@monaca/kernel";
import type { RevocationLookup, ToolAuditSink } from "@monaca/mcp";

export const MODULE_CAPABILITY_HEADER = "x-monaca-module-capability";
export const CAPABILITY_TTL_SECONDS = 30;

export interface ModuleCapability {
  readonly module: string;
  readonly tenant_id: string;
  readonly org_id: string;
  readonly account_id: string;
  readonly agent_id?: string;
  readonly aud: string;
  readonly scopes: readonly string[];
  readonly exp: number;
  readonly nonce: string;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const NAME_PATTERN = /^[a-z][a-z0-9-]{0,39}$/;
const replayedNonces = new Map<string, number>();

function canonical(value: ModuleCapability): string {
  return JSON.stringify({
    module: value.module,
    tenant_id: value.tenant_id,
    org_id: value.org_id,
    account_id: value.account_id,
    ...(value.agent_id === undefined ? {} : { agent_id: value.agent_id }),
    aud: value.aud,
    scopes: [...value.scopes],
    exp: value.exp,
    nonce: value.nonce,
  });
}

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function unb64(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "base64url"));
}

async function key(secret: string): Promise<CryptoKey> {
  if (secret.length < 32) throw new Error("module worker secret must be at least 32 characters");
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function signModuleCapability(payload: ModuleCapability, secret: string): Promise<string> {
  validateCapability(payload);
  const body = b64(encoder.encode(canonical(payload)));
  const signature = await crypto.subtle.sign("HMAC", await key(secret), encoder.encode(body));
  return `${body}.${b64(new Uint8Array(signature))}`;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  let different = a.length ^ b.length;
  const size = Math.max(a.length, b.length);
  for (let index = 0; index < size; index += 1) {
    different |= (a[index % (a.length || 1)] ?? 0) ^ (b[index % (b.length || 1)] ?? 0);
  }
  return different === 0;
}

export interface VerifyCapabilityOptions {
  readonly now?: number;
  readonly expectedModule?: string;
  readonly expectedAudience?: string;
  readonly expectedTenant?: string;
  readonly expectedOrg?: string;
  readonly expectedScopes?: readonly string[];
  readonly consumeReplay?: boolean;
}

export async function verifyModuleCapability(
  encoded: string | null | undefined,
  secret: string,
  options: VerifyCapabilityOptions = {},
): Promise<ModuleCapability> {
  if (typeof encoded !== "string") throw new Error("missing module capability");
  const parts = encoded.split(".");
  if (parts.length !== 2 || parts.some((part) => part.length === 0)) throw new Error("malformed module capability");
  const [body, signature] = parts as [string, string];
  let payload: ModuleCapability;
  try {
    payload = JSON.parse(decoder.decode(unb64(body))) as ModuleCapability;
  } catch {
    throw new Error("malformed module capability payload");
  }
  validateCapability(payload);
  const supplied = unb64(signature);
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", await key(secret), encoder.encode(body)));
  if (!constantTimeEqual(expected, supplied)) throw new Error("invalid module capability signature");
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (payload.exp < now || payload.exp > now + CAPABILITY_TTL_SECONDS) throw new Error("expired module capability");
  if (options.expectedModule !== undefined && payload.module !== options.expectedModule) throw new Error("module capability mismatch");
  if (options.expectedAudience !== undefined && payload.aud !== options.expectedAudience) throw new Error("module capability audience mismatch");
  if (options.expectedTenant !== undefined && payload.tenant_id !== options.expectedTenant) throw new Error("module capability tenant mismatch");
  if (options.expectedOrg !== undefined && payload.org_id !== options.expectedOrg) throw new Error("module capability org mismatch");
  for (const scope of options.expectedScopes ?? []) {
    if (!payload.scopes.includes(scope)) throw new Error("module capability scope mismatch");
  }
  for (const [nonce, expiry] of replayedNonces) {
    if (expiry < now) replayedNonces.delete(nonce);
  }
  const replayKey = `${payload.module}:${payload.nonce}`;
  if (options.consumeReplay !== false) {
    if (replayedNonces.has(replayKey)) throw new Error("replayed module capability");
    replayedNonces.set(replayKey, payload.exp);
  }
  return payload;
}

export function validateCapability(payload: ModuleCapability): void {
  if (!payload || typeof payload !== "object") throw new Error("invalid module capability payload");
  if (!NAME_PATTERN.test(payload.module)) throw new Error("invalid module capability module");
  for (const field of [payload.tenant_id, payload.org_id, payload.account_id, payload.aud]) {
    if (typeof field !== "string" || field.length === 0 || field.length > 512) throw new Error("invalid module capability claim");
  }
  if (payload.agent_id !== undefined && (typeof payload.agent_id !== "string" || payload.agent_id.length > 512)) throw new Error("invalid agent claim");
  if (!Array.isArray(payload.scopes) || payload.scopes.some((scope) => typeof scope !== "string" || scope.length > 128)) throw new Error("invalid module capability scopes");
  if (!Number.isInteger(payload.exp) || !NONCE_PATTERN.test(payload.nonce)) throw new Error("invalid module capability expiry or nonce");
}

export function assertStructuredDbRequest(
  request: ModuleDbRequest,
  manifest: ModuleManifest,
  capability: ModuleCapability,
): void {
  if (request.module !== manifest.name || capability.module !== manifest.name) throw new Error("module database scope mismatch");
  if (request.scope.tenantId !== capability.tenant_id || (request.scope.kind === "org" && request.scope.orgId !== capability.org_id)) throw new Error("module database identity mismatch");
  if (!/^[a-z][a-z0-9_]{0,62}$/.test(request.table) || !request.table.startsWith(manifest.tablePrefix)) throw new Error("module table is outside manifest prefix");
  if (!["select", "insert", "update", "delete"].includes(request.operation)) throw new Error("unsupported module database operation");
  for (const columns of [request.columns, Object.keys(request.filters ?? {}), Object.keys(request.values ?? {})]) {
    for (const column of columns ?? []) if (!/^[a-z][a-z0-9_]{0,62}$/.test(column)) throw new Error("invalid module database column");
  }
  const needed = request.operation === "select" || request.operation === "delete" ? "db:read" : "db:write";
  if (!capability.scopes.includes(needed) && !capability.scopes.includes("*")) throw new Error("module database scope denied");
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
  readonly process: { kill(): void } | undefined;
  readonly url: string;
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
}

/** Hosts declarative manifests and proxies to isolated workers; no module implementation is imported. */
export class ModuleHost {
  readonly #options: ModuleHostOptions;
  readonly #manifests: ReadonlyMap<string, ModuleManifest>;
  readonly #workers = new Map<string, WorkerProcess>();
  readonly #broker: ModuleDbBroker | undefined;

  constructor(options: ModuleHostOptions) {
    this.#options = options;
    this.#manifests = new Map(options.manifests.map((manifest) => [manifest.name, manifest]));
    this.#broker = options.db === undefined ? undefined : new ModuleDbBroker(this.#manifests, options.db);
  }

  async start(): Promise<void> {
    if (this.#options.config.getOr("MONACA_ENV", "dev") === "prod") {
      for (const manifest of this.#options.manifests) {
        const url = this.workerUrl(manifest);
        if (url === undefined) throw new Error(`module worker boundary is required in production for ${manifest.name}`);
        if (this.secretFor(manifest) === undefined) throw new Error(`module worker secret is required for ${manifest.name}`);
      }
    }
    for (const manifest of this.#options.manifests) {
      const url = this.workerUrl(manifest);
      if (url !== undefined) this.#workers.set(manifest.name, { process: undefined, url });
      this.mount(manifest);
      this.mountBroker(manifest);
    }
  }

  async stop(): Promise<void> {
    for (const worker of this.#workers.values()) worker.process?.kill();
    this.#workers.clear();
  }

  get broker(): ModuleDbBroker | undefined {
    return this.#broker;
  }

  private workerUrl(manifest: ModuleManifest): string | undefined {
    const key = `MONACA_MODULE_WORKER_URL_${manifest.name.replaceAll("-", "_").toUpperCase()}`;
    return this.#options.config.get(key);
  }

  private secretFor(manifest: ModuleManifest): string | undefined {
    return this.#options.config.get(`MONACA_MODULE_WORKER_SECRET_${manifest.name.replaceAll("-", "_").toUpperCase()}`);
  }

  private mount(manifest: ModuleManifest): void {
    const metadataPath = manifest.rootMetadataPaths?.[0];
    if (metadataPath !== undefined) {
      this.#options.app.get(metadataPath, (context) => context.json({
        resource: `${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}${manifest.mountPath}`,
        authorization_servers: [`${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}/t/${this.#options.config.getOr("MONACA_MCP_DEMO_TENANT", "demo")}`],
        scopes_supported: manifest.toolScopes ?? [],
        bearer_methods_supported: ["header"],
      }));
    }
    const handler = async (context: Context): Promise<Response> => {
      const worker = this.#workers.get(manifest.name);
      if (worker?.url !== undefined) return this.forward(context, manifest, worker.url);
      const metadata = `${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}${manifest.rootMetadataPaths?.[0] ?? `/.well-known/oauth-protected-resource${manifest.mountPath}`}`;
      return new Response(null, { status: 401, headers: { "www-authenticate": `Bearer resource_metadata="${metadata}"` } });
    };
    this.#options.app.all(manifest.mountPath, handler as never);
    this.#options.app.all(`${manifest.mountPath}/*`, handler as never);
  }

  private mountBroker(manifest: ModuleManifest): void {
    const brokerPath = `/internal/module-broker/${manifest.name}`;
    this.#options.app.post(brokerPath, async (context) => {
      const secret = this.secretFor(manifest);
      if (secret === undefined || this.#broker === undefined) return context.json({ error: "module broker unavailable" }, 503);
      let capability: ModuleCapability;
      try {
        capability = await verifyModuleCapability(context.req.header(MODULE_CAPABILITY_HEADER), secret, {
          expectedModule: manifest.name,
          expectedAudience: `${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}${manifest.mountPath}`,
          // The broker is the final capability boundary and consumes the nonce atomically; a
          // capability cannot be replayed by a worker or another internal caller.
        });
      } catch {
        return context.json({ error: "invalid module capability" }, 403);
      }
      let request: ModuleDbRequest;
      try {
        request = (await context.req.json()) as ModuleDbRequest;
      } catch {
        return context.json({ error: "invalid module database request" }, 400);
      }
      try {
        const result = await this.#broker.execute(request, capability);
        return context.json(result);
      } catch {
        return context.json({ error: "module database request denied" }, 403);
      }
    });
  }

  private async forward(context: Context, manifest: ModuleManifest, url: string): Promise<Response> {
    const authorization = context.req.header("authorization");
    if (authorization === undefined || !authorization.startsWith("Bearer ")) {
      return new Response(null, { status: 401, headers: { "www-authenticate": `Bearer resource_metadata="${url}"` } });
    }
    const audience = `${this.#options.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080")}${manifest.mountPath}`;
    // The issuer-aware registry selects and verifies the tenant key set from the token issuer;
    // the host does not pin every worker request to the demo tenant.
    const token = await this.#options.verifier.verifyAccessToken(authorization.slice(7), {
      issuer: "",
      audience,
    });
    const now = Math.floor(Date.now() / 1000);
    const capability: ModuleCapability = {
      module: manifest.name,
      tenant_id: token.tid,
      org_id: token.org,
      account_id: token.sub,
      ...(token.act?.sub === undefined ? {} : { agent_id: token.act.sub }),
      aud: audience,
      scopes: token.scope,
      exp: Math.min(token.exp, now + CAPABILITY_TTL_SECONDS),
      nonce: crypto.randomUUID().replaceAll("-", ""),
    };
    const secret = this.secretFor(manifest);
    if (secret === undefined) throw new Error(`module worker secret is required for ${manifest.name}`);
    const capabilityHeader = await signModuleCapability(capability, secret);
    const headers = new Headers(context.req.raw.headers);
    // Workers receive only the short-lived capability; browser cookies, bearer credentials and
    // internal gateway headers never cross the trust boundary.
    headers.delete("authorization");
    headers.delete("cookie");
    headers.delete("x-monaca-internal-secret");
    headers.delete(MODULE_CAPABILITY_HEADER);
    headers.set(MODULE_CAPABILITY_HEADER, capabilityHeader);
    return fetch(new URL(context.req.path, url), { method: context.req.method, headers, body: context.req.method === "GET" || context.req.method === "HEAD" ? undefined : context.req.raw.body });
  }
}
