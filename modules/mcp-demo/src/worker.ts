import { Hono } from "hono";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import {
  MODULE_CAPABILITY_HEADER,
  loadModuleVerificationKey,
  verifyModuleCapability,
  type ModuleCapability,
  type ModuleDbRequest,
  type ModuleDbResult,
} from "@monaca/kernel";

/**
 * Isolated entry point for the demo MCP worker.  This file deliberately does not import the
 * module definition (`src/index.ts`) or a database client.  The gateway sends a short-lived,
 * signed capability and all storage goes through the structured broker protocol.
 */
export const WORKER_MODULE = "mcp-demo";
export const WORKER_PATH = "/mcp/demo";
export const WORKER_VERSION = "0.1.0";
export const WORKER_CAPABILITY_HEADER = MODULE_CAPABILITY_HEADER;

export interface WorkerOptions {
  readonly publicKey: string | CryptoKey;
  readonly brokerUrl: string;
  readonly audience: string;
  readonly mountPath?: string;
  readonly now?: () => number;
}

export type WorkerCapability = ModuleCapability;

/** Verify the gateway signature. The broker consumes the nonce in shared storage. */
export async function verifyWorkerCapability(
  encoded: string | null | undefined,
  options: WorkerOptions,
): Promise<WorkerCapability> {
  const publicKey = typeof options.publicKey === "string"
    ? await loadModuleVerificationKey(options.publicKey)
    : options.publicKey;
  return verifyModuleCapability(encoded, publicKey, {
    now: Math.floor((options.now ?? (() => Date.now() / 1000))()),
    expectedModule: WORKER_MODULE,
    expectedAudience: options.audience,
  });
}

function hasScope(capability: WorkerCapability, scope: string): boolean {
  return capability.scopes.includes(scope);
}

async function brokerRequestWithCapability(
  capabilityHeader: string,
  capability: WorkerCapability,
  options: WorkerOptions,
  request: Omit<ModuleDbRequest, "module" | "scope">,
): Promise<ModuleDbResult> {
  const body: ModuleDbRequest = {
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
  const result = (await response.json()) as ModuleDbResult;
  if (!result || !Array.isArray(result.rows) || !Number.isInteger(result.count)) throw new Error("invalid module broker response");
  return result;
}

const deleteInput = z.object({ id: z.string().uuid() });

/** Build a worker app for tests or a Bun process. */
export async function createWorkerApp(options: WorkerOptions): Promise<Hono> {
  const app = new Hono();
  const publicKey = typeof options.publicKey === "string"
    ? await loadModuleVerificationKey(options.publicKey)
    : options.publicKey;
  app.get("/healthz", (context) => context.json({ status: "ok", service: "monaca-mcp-demo-worker" }));
  app.get("/.well-known/oauth-protected-resource/mcp/demo", (context) => context.json({
    resource: options.audience,
    scopes_supported: ["tools:read", "tools:write"],
    bearer_methods_supported: ["header"],
  }));

  app.all(options.mountPath ?? WORKER_PATH, async (context) => {
    const capabilityHeader = context.req.header(WORKER_CAPABILITY_HEADER);
    let capability: WorkerCapability;
    try {
      capability = await verifyWorkerCapability(capabilityHeader, { ...options, publicKey });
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
          tool: "list_notes",
          operation: "select",
          table: "mod_mcp_demo_notes",
          columns: ["id", "title"],
          limit: 100,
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
          tool: "delete_note",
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

export async function startWorker() {
  const address = process.env.MONACA_MODULE_WORKER_ADDR ?? "0.0.0.0:8090";
  const separator = address.lastIndexOf(":");
  const hostname = separator === -1 ? "0.0.0.0" : address.slice(0, separator);
  const port = Number(separator === -1 ? address : address.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid MONACA_MODULE_WORKER_ADDR");
  const app = await createWorkerApp({
    publicKey: requiredEnv("MONACA_MODULE_CAPABILITY_PUBLIC_KEY"),
    brokerUrl: requiredEnv("MONACA_MODULE_BROKER_URL"),
    audience: requiredEnv("MONACA_MODULE_WORKER_AUDIENCE"),
    mountPath: process.env.MONACA_MCP_DEMO_MOUNT,
  });
  return Bun.serve({ hostname, port, fetch: app.fetch });
}

if (import.meta.main) {
  const server = await startWorker();
  process.stdout.write(`mcp-demo worker listening on ${server.hostname}:${server.port}\n`);
}
