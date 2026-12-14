import type { SQL } from "bun";

/**
 * The tenant/org a module query runs as.
 *
 * The ids are the typed strings a verified token carries (`ten_…`, `org_…`), not UUIDs: the
 * gateway's implementation decodes them and resolves the database and schema. A module never
 * names a database or a schema itself.
 */
export type ModuleDbScope =
  | { readonly kind: "tenant"; readonly tenantId: string }
  | { readonly kind: "org"; readonly tenantId: string; readonly orgId: string };

/**
 * The module data plane. `run` opens a transaction whose `search_path` is the scope's schema and
 * hands it to the module; module SQL is unqualified and may only touch its `mod_<name>_*` tables.
 * The connection is the least-privilege `monaca_module` login, never the admin or app DSN.
 */

export type ModuleDbOperation = "select" | "insert" | "update" | "delete";
export type ModuleDbValue = string | number | boolean | null;
export type ModuleDbRecord = Readonly<Record<string, ModuleDbValue>>;

/** Structured data-plane request. Identifiers are validated by the broker; SQL is never accepted. */
export interface ModuleDbRequest {
  readonly module: string;
  readonly tool: string;
  readonly scope: ModuleDbScope;
  readonly operation: ModuleDbOperation;
  readonly table: string;
  readonly limit?: number;
  readonly columns?: readonly string[];
  readonly filters?: ModuleDbRecord;
  readonly values?: ModuleDbRecord;
}

export interface ModuleDbResult {
  readonly rows: readonly ModuleDbRecord[];
  readonly count: number;
}
export interface ModuleDb {
  /** Structured worker-safe operation; absent only on legacy local test adapters. */
  request?(request: ModuleDbRequest): Promise<ModuleDbResult>;
  /** Local development adapter retained for in-process kernel tests; never crosses worker boundary. */
  run<T>(scope: ModuleDbScope, fn: (tx: SQL) => Promise<T>): Promise<T>;
}
