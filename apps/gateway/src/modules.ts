import type { ModuleManifest } from "@monaca/kernel";

/**
 * Production module registry. This file contains data only: the gateway never imports an
 * untrusted module implementation. `entry` is executed by a separately spawned worker.
 */
export const modules: readonly ModuleManifest[] = [
  {
    name: "mcp-demo",
    version: "0.1.0",
    entry: "modules/mcp-demo/src/worker.ts",
    mountPath: "/mcp/demo",
    rootMetadataPaths: ["/.well-known/oauth-protected-resource/mcp/demo"],
    toolScopes: ["tools:read", "tools:write"],
    toolScopeMap: { list_notes: ["tools:read"], delete_note: ["tools:write"] },
    databasePermissions: [
      { tool: "list_notes", table: "mod_mcp_demo_notes", scope: "org", operation: "select", columns: ["id", "title"], maxRows: 100, requiredScopes: ["tools:read"] },
      { tool: "delete_note", table: "mod_mcp_demo_notes", scope: "org", operation: "delete", filterArguments: { id: "id" }, requiredScopes: ["tools:write"] },
    ],
    policy: "default-deny",
    tablePrefix: "mod_mcp_demo_",
    allowedEnv: ["MONACA_PUBLIC_BASE_URL", "MONACA_MCP_DEMO_TENANT", "MONACA_MCP_DEMO_RESOURCE"],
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
  },
];
