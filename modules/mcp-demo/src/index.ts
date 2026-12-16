/**
 * The demo MCP resource server, mounted at `/mcp/demo` (contract §9, architecture §6).
 *
 * Built on the official `@modelcontextprotocol/sdk` (1.32.1) Streamable HTTP transport — the
 * `WebStandardStreamableHTTPServerTransport` variant, which is the one meant for Bun (the Node
 * `StreamableHTTPServerTransport` is a compatibility wrapper around it). Transport choice:
 * **stateless** (`sessionIdGenerator: undefined`, a fresh server+transport per request, which is
 * the SDK's documented stateless pattern) and **JSON responses** (`enableJsonResponse: true`, a
 * spec-legal alternative to SSE) — deterministic to test and no per-session stream lifecycle to
 * leak behind the gateway.
 *
 * Authorization is not this module's job: every request first passes the `@monaca/mcp` guard
 * (bearer → verification → per-tool scope → audit-before-response). The guard hands the verified
 * token to the route handler through the Hono context; the tool handlers only ever run for an
 * allowed call.
 *
 * M0 keeps the notes in module memory: one demo org, no `mod_mcp_demo_*` tables, no DB handle.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { createToken, defineModule, type Module, type ModuleContext } from "@monaca/kernel";
import {
  CedarToolPolicy,
  MCP_GUARD_KEY,
  resourceGuard,
  type RevocationLookup,
  type ToolAuditSink,
} from "@monaca/mcp";
import { type Context } from "hono";
import { z } from "zod";

/**
 * The audit sink the module writes every `tools/call` through (contract §9: before the response).
 * The gateway provides it over the kernel registry — it is the side that knows
 * `MONACA_SERVER_URL` and `MONACA_INTERNAL_SECRET`. Resolving a missing sink fails the boot:
 * an unaudited tool call must never be possible (fail closed by construction).
 */
export const AUDIT_SINK_TOKEN = createToken<ToolAuditSink>("mcp-demo:audit-sink");

/**
 * The live revocation set the gateway feeds from `/internal/tenants/{slug}/revocations`.
 *
 * The guard already knows how to consult one; the demo has to be handed it, or every revoked
 * grant keeps working for the full delegated-token TTL. Optional so a unit-test kernel without a
 * server can still mount the module.
 */
export const REVOCATIONS_TOKEN = createToken<RevocationLookup>("mcp-demo:revocations");

/**
 * The default tool policy. It is deliberately principal-aware: an ordinary user token and an
 * agent token are different entity types, which is what makes the guard's `act` reading testable.
 * A deployment replaces it through `MONACA_MCP_DEMO_CEDAR_POLICY`, or disables it with `off`.
 */
const DEFAULT_TOOL_POLICY = `
permit(principal is Agent, action, resource);
permit(principal is Account, action, resource);
`;

/** The fixed M0 tool → scope map (contract §9). An empty list would mean "any authenticated caller". */
export const DEMO_TOOL_SCOPES = {
  list_notes: ["tools:read"],
  delete_note: ["tools:write"],
} as const satisfies Readonly<Record<string, readonly string[]>>;

export const MCP_DEMO_MODULE_NAME = "mcp-demo";
const MODULE_VERSION = "0.1.0";

// ---------------------------------------------------------------------------
// compile-time proof that the kernel's and @monaca/mcp's VerifiedToken copies
// stay assignable both ways (contract §4.2; packages/mcp/src/types.ts header).
// ---------------------------------------------------------------------------
import type { VerifiedToken as KernelVerifiedToken } from "@monaca/kernel";
import type { VerifiedToken as McpVerifiedToken } from "@monaca/mcp";

type AssertAssignable<From, To> = From extends To ? (To extends From ? true : never) : never;
export type VerifiedTokenCopiesMatch = [
  AssertAssignable<McpVerifiedToken, KernelVerifiedToken>,
  AssertAssignable<KernelVerifiedToken, McpVerifiedToken>,
];

// ---------------------------------------------------------------------------
// config derivation
// ---------------------------------------------------------------------------

interface DemoConfig {
  readonly mountPath: string;
  readonly issuer: string;
  readonly audience: string;
  readonly resourceMetadataUrl: string;
  readonly toolPolicies: CedarToolPolicy | undefined;
}

function demoConfig(ctx: ModuleContext): DemoConfig {
  const publicBaseUrl = ctx.config.getOr("MONACA_PUBLIC_BASE_URL", "http://localhost:8080").replace(/\/+$/, "");
  const tenant = ctx.config.getOr("MONACA_MCP_DEMO_TENANT", "demo");
  const audience = ctx.config.getOr("MONACA_MCP_DEMO_RESOURCE", `${publicBaseUrl}${ctx.mountPath}`);
  const policyText = ctx.config.getOr("MONACA_MCP_DEMO_CEDAR_POLICY", DEFAULT_TOOL_POLICY);
  return {
    mountPath: ctx.mountPath,
    issuer: `${publicBaseUrl}/t/${tenant}`,
    audience,
    // RFC 9728: the metadata document lives at this well-known path for the resource.
    resourceMetadataUrl: `${publicBaseUrl}/.well-known/oauth-protected-resource${ctx.mountPath}`,
    toolPolicies:
      policyText === "off" ? undefined : new CedarToolPolicy({ policies: policyText }),
  };
}

// ---------------------------------------------------------------------------
// the module
// ---------------------------------------------------------------------------

/**
 * A fresh MCP server per request (stateless pattern). Tool handlers are trivial; the guard has
 * already authenticated, scope-checked and audited the call by the time they run.
 */
async function handleMcpRequest(c: Context, ctx: ModuleContext): Promise<Response> {
  const guardContext = c.get(MCP_GUARD_KEY);
  const token = guardContext.token;
  const scope =
    token.tid === "" || token.org === ""
      ? undefined
      : ({ kind: "org", tenantId: token.tid, orgId: token.org } as const);
  const server = new McpServer({ name: "monaca-mcp-demo", version: MODULE_VERSION });

  server.registerTool("list_notes", { title: "List notes", description: "List the demo notes." }, async () => {
    if (scope === undefined) {
      return { content: [{ type: "text", text: "token has no tenant/org scope" }], isError: true };
    }
    try {
      if (ctx.db.request === undefined) throw new Error("structured module database unavailable");
      const result = await ctx.db.request({
        module: MCP_DEMO_MODULE_NAME,
        tool: "list_notes",
        scope,
        operation: "select",
        table: "mod_mcp_demo_notes",
        columns: ["id", "title"],
      });
      const notes = result.rows;
      return { content: [{ type: "text", text: JSON.stringify({ notes }) }] };
    } catch (error) {
      ctx.logger.error("list_notes failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      return { content: [{ type: "text", text: "notes storage unavailable" }], isError: true };
    }
  });

  server.registerTool(
    "delete_note",
    {
      title: "Delete note",
      description: "Delete one demo note by id.",
      inputSchema: z.object({ id: z.string().uuid().describe("The note id to delete.") }),
    },
    async ({ id }) => {
      if (scope === undefined) {
        return { content: [{ type: "text", text: "token has no tenant/org scope" }], isError: true };
      }
      try {
        if (ctx.db.request === undefined) throw new Error("structured module database unavailable");
        const result = await ctx.db.request({
          module: MCP_DEMO_MODULE_NAME,
          tool: "delete_note",
          scope,
          operation: "delete",
          table: "mod_mcp_demo_notes",
          filters: { id },
        });
        const rows = result.rows;
        if (rows.length === 0) {
          return { content: [{ type: "text", text: `no such note: ${id}` }], isError: true };
        }
        return { content: [{ type: "text", text: JSON.stringify({ deleted: id }) }] };
      } catch (error) {
        ctx.logger.error("delete_note failed", {
          error: error instanceof Error ? error.message : String(error),
        });
        return { content: [{ type: "text", text: "notes storage unavailable" }], isError: true };
      }
    },
  );

  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });
  await server.connect(transport);
  const parsedBody: unknown = guardContext.body;
  return transport.handleRequest(c.req.raw, parsedBody === undefined ? undefined : { parsedBody });
}

export const mcpDemoModule: Module = defineModule({
  name: MCP_DEMO_MODULE_NAME,
  version: MODULE_VERSION,
  migrations: [
    {
      version: 1,
      description: "demo notes table and seed rows",
      scope: "org",
      sql: `CREATE TABLE IF NOT EXISTS mod_mcp_demo_notes (
  id         uuid PRIMARY KEY,
  title      text NOT NULL,
  body       text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by uuid NOT NULL
);
INSERT INTO mod_mcp_demo_notes (id, title, body, created_by) VALUES
  ('00000000-0000-7000-8000-000000000001','Welcome to Monaca','','00000000-0000-7000-8000-000000000000'),
  ('00000000-0000-7000-8000-000000000002','Agents get delegated tokens','','00000000-0000-7000-8000-000000000000')
ON CONFLICT (id) DO NOTHING;`,
    },
  ],
  // No mountPath here: the gateway passes it through kernel `mountOverrides`
  // (MONACA_MCP_DEMO_MOUNT, default `/mcp/demo`), which is the documented override point.

  routes(app, ctx): void {
    const config = demoConfig(ctx);
    const auditSink = ctx.registry.resolve(AUDIT_SINK_TOKEN);
    const revocations = ctx.registry.tryResolve(REVOCATIONS_TOKEN);

    app.use("*", async (c, next) => {
      if (new URL(c.req.url).pathname !== ctx.mountPath) return c.notFound();
      await next();
    });

    app.use(
      "*",
      resourceGuard({
        verifier: ctx.verifier,
        scopeMap: DEMO_TOOL_SCOPES,
        resourceMetadataUrl: config.resourceMetadataUrl,
        expect: { issuer: config.issuer, audience: config.audience },
        auditSink,
        ...(revocations === undefined ? {} : { revocations }),
        ...(config.toolPolicies === undefined ? {} : { toolPolicies: config.toolPolicies }),
        logger: ctx.logger,
      }),
    );
    app.all("*", (c) => handleMcpRequest(c, ctx));
  },

  rootRoutes(app, ctx): void {
    // RFC 9728 Protected Resource Metadata — the only root path a module may claim
    // (the kernel rejects anything outside /.well-known/).
    const config = demoConfig(ctx);
    app.get(`/.well-known/oauth-protected-resource${ctx.mountPath}`, (c) =>
      c.json({
        resource: config.audience,
        authorization_servers: [config.issuer],
        scopes_supported: ["tools:read", "tools:write"],
        bearer_methods_supported: ["header"],
      }),
    );
  },
});
