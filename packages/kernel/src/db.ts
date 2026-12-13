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
export interface ModuleDb {
  run<T>(scope: ModuleDbScope, fn: (tx: SQL) => Promise<T>): Promise<T>;
}
