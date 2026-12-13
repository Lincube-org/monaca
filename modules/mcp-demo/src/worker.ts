import { Hono } from "hono";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";

interface BrokerRequest {
  readonly module: string;
  readonly scope: { readonly kind: "org"; readonly tenantId: string; readonly orgId: string };
  readonly operation: "select" | "insert" | "update" | "delete";
  readonly table: string;
  readonly columns?: readonly string[];
  readonly filters?: Readonly<Record<string, string | number | boolean | null>>;
  readonly values?: Readonly<Record<string, string | number | boolean | null>>;
}

interface BrokerResult {
  readonly rows: readonly Readonly<Record<string, string | number | boolean | null>>[];
  readonly count: number;
}

/**
 * Isolated entry point for the demo MCP worker.  This file deliberately does not import the
 * module definition (`src/index.ts`) or a database client.  The gateway sends a short-lived,
 * signed capability and all storage goes through the structured broker protocol.
 */
export const WORKER_MODULE = "mcp-demo";
export const WORKER_PATH = "/mcp/demo";
export const WORKER_VERSION = "0.1.0";
export const WORKER_CAPABILITY_HEADER = "x-monaca-module-capability";
const CAPABILITY_TTL_SECONDS = 30;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;
const NAME_PATTERN = /^[a-z][a-z0-9-]{0,39}$/;
const ID_PATTERN = /^[a-zA-Z0-9_:-]{1,512}$/;
const replayedNonces = new Map<string, number>();
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface WorkerOptions {
  readonly secret: string;
  readonly brokerUrl: string;
  readonly audience: string;
  readonly now?: () => number;
}

export interface WorkerCapability {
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

function unb64(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "base64url"));
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (secret.length < 32) throw new Error("module worker secret must be at least 32 characters");
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
}

function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  let different = left.length ^ right.length;
  const size = Math.max(left.length, right.length);
  for (let index = 0; index < size; index += 1) {
    different |= (left[index % (left.length || 1)] ?? 0) ^ (right[index % (right.length || 1)] ?? 0);
  }
  return different === 0;
}

function validateCapability(value: unknown): asserts value is WorkerCapability {
  if (value === null || typeof value !== "object") throw new Error("invalid module capability payload");
  const payload = value as Partial<WorkerCapability>;
  if (payload.module !== WORKER_MODULE || !NAME_PATTERN.test(payload.module)) throw new Error("module capability mismatch");
  for (const claim of [payload.tenant_id, payload.org_id, payload.account_id, payload.aud]) {
    if (typeof claim !== "string" || !ID_PATTERN.test(claim)) throw new Error("invalid module capability claim");
  }
  if (payload.agent_id !== undefined && (typeof payload.agent_id !== "string" || !ID_PATTERN.test(payload.agent_id))) {
    throw new Error("invalid module capability agent");
  }
  if (!Array.isArray(payload.scopes) || payload.scopes.some((scope) => typeof scope !== "string" || scope.length === 0 || scope.length > 128)) {
    throw new Error("invalid module capability scopes");
  }
  if (!Number.isInteger(payload.exp) || typeof payload.nonce !== "string" || !NONCE_PATTERN.test(payload.nonce)) {
    throw new Error("invalid module capability expiry or nonce");
  }
}

/** Verify the gateway capability and consume its nonce.  No bearer token is accepted here. */
export async function verifyWorkerCapability(
  encoded: string | null | undefined,
  options: WorkerOptions,
): Promise<WorkerCapability> {
  if (typeof encoded !== "string") throw new Error("missing module capability");
  const parts = encoded.split(".");
  if (parts.length !== 2 || parts.some((part) => part.length === 0)) throw new Error("malformed module capability");
  const [body, signature] = parts as [string, string];
  let payload: WorkerCapability;
  try {
    payload = JSON.parse(decoder.decode(unb64(body))) as WorkerCapability;
  } catch {
    throw new Error("malformed module capability payload");
  }
  validateCapability(payload);
  if (payload.aud !== options.audience) throw new Error("module capability audience mismatch");
  const supplied = unb64(signature);
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(options.secret), encoder.encode(body)));
  if (!constantTimeEqual(expected, supplied)) throw new Error("invalid module capability signature");
  const now = Math.floor((options.now ?? (() => Date.now() / 1000))());
  if (payload.exp < now || payload.exp > now + CAPABILITY_TTL_SECONDS) throw new Error("expired module capability");
  for (const [nonce, expiry] of replayedNonces) {
    if (expiry < now) replayedNonces.delete(nonce);
  }
  const replayKey = `${payload.module}:${payload.nonce}`;
  if (replayedNonces.has(replayKey)) throw new Error("replayed module capability");
  replayedNonces.set(replayKey, payload.exp);
  return payload;
}

function hasScope(capability: WorkerCapability, scope: string): boolean {
  return capability.scopes.includes(scope) || capability.scopes.includes("*");
}

async function brokerRequestWithCapability(
  capabilityHeader: string,
  capability: WorkerCapability,
  options: WorkerOptions,
  request: Omit<BrokerRequest, "module" | "scope">,
): Promise<BrokerResult> {
  const body: BrokerRequest = {
    ...request,
    module: WORKER_MODULE,
    scope: { kind: "org", tenantId: capability.tenant_id, orgId: capability.org_id },
  };
  const response = await fetch(options.brokerUrl, {
    method: "POST",
    headers: { "content-type": "application/json", [WORKER_CAPABILITY_HEADER]: capabilityHeader },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error("module database broker rejected request");
  const result = (await response.json()) as BrokerResult;
  if (!result || !Array.isArray(result.rows) || !Number.isInteger(result.count)) throw new Error("invalid module broker response");
  return result;
}

const deleteInput = z.object({ id: z.string().uuid() });

/** Build a worker app for tests or a Bun process. */
export function createWorkerApp(options: WorkerOptions): Hono {
  const app = new Hono();
  app.get("/healthz", (context) => context.json({ status: "ok", service: "monaca-mcp-demo-worker" }));
  app.get("/.well-known/oauth-protected-resource/mcp/demo", (context) => context.json({
    resource: options.audience,
    scopes_supported: ["tools:read", "tools:write"],
    bearer_methods_supported: ["header"],
  }));

  app.all(WORKER_PATH, async (context) => {
    const capabilityHeader = context.req.header(WORKER_CAPABILITY_HEADER);
    let capability: WorkerCapability;
    try {
      capability = await verifyWorkerCapability(capabilityHeader, options);
    } catch (error) {
      return context.json({ error: error instanceof Error ? error.message : "invalid module capability" }, 403);
    }

    let parsedBody: unknown;
    if (context.req.method !== "GET" && context.req.method !== "HEAD") {
      try {
        parsedBody = await context.req.json();
      } catch {
        return context.json({ error: "invalid MCP request" }, 400);
      }
    }
    const server = new McpServer({ name: "monaca-mcp-demo", version: WORKER_VERSION });
    server.registerTool("list_notes", { title: "List notes", description: "List the demo notes." }, async () => {
      if (!hasScope(capability, "tools:read")) {
        return { content: [{ type: "text", text: "scope denied" }], isError: true };
      }
      try {
        const result = await brokerRequestWithCapability(capabilityHeader as string, capability, options, {
          operation: "select",
          table: "mod_mcp_demo_notes",
          columns: ["id", "title"],
        });
        return { content: [{ type: "text", text: JSON.stringify({ notes: result.rows }) }] };
      } catch {
        return { content: [{ type: "text", text: "notes storage unavailable" }], isError: true };
      }
    });
    server.registerTool("delete_note", {
      title: "Delete note",
      description: "Delete one demo note by id.",
      inputSchema: z.object({ id: z.string().uuid().describe("The note id to delete.") }),
    }, async ({ id }) => {
      const parsed = deleteInput.safeParse({ id });
      if (!parsed.success || !hasScope(capability, "tools:write")) {
        return { content: [{ type: "text", text: "scope denied" }], isError: true };
      }
      try {
        const result = await brokerRequestWithCapability(capabilityHeader as string, capability, options, {
          operation: "delete",
          table: "mod_mcp_demo_notes",
          filters: { id: parsed.data.id },
        });
        if (result.count === 0) return { content: [{ type: "text", text: `no such note: ${parsed.data.id}` }], isError: true };
        return { content: [{ type: "text", text: JSON.stringify({ deleted: parsed.data.id }) }] };
      } catch {
        return { content: [{ type: "text", text: "notes storage unavailable" }], isError: true };
      }
    });
    const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    return transport.handleRequest(context.req.raw, parsedBody === undefined ? undefined : { parsedBody });
  });
  return app;
}

function requiredEnv(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") throw new Error(`${name} is required`);
  return value;
}

export function startWorker() {
  const address = process.env.MONACA_MODULE_WORKER_ADDR ?? "0.0.0.0:8090";
  const separator = address.lastIndexOf(":");
  const hostname = separator === -1 ? "0.0.0.0" : address.slice(0, separator);
  const port = Number(separator === -1 ? address : address.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid MONACA_MODULE_WORKER_ADDR");
  const app = createWorkerApp({
    secret: requiredEnv("MONACA_MODULE_WORKER_SECRET"),
    brokerUrl: requiredEnv("MONACA_MODULE_BROKER_URL"),
    audience: requiredEnv("MONACA_MODULE_WORKER_AUDIENCE"),
  });
  return Bun.serve({ hostname, port, fetch: app.fetch });
}

if (import.meta.main) {
  const server = startWorker();
  process.stdout.write(`mcp-demo worker listening on ${server.hostname}:${server.port}\n`);
}
