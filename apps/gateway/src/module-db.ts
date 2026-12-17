/**
 * The gateway's module data plane: a least-privilege `monaca_module` connection, tenant/org
 * resolution, and a transaction-scoped `search_path`.
 *
 * The module never names a database or a schema. The typed ids in a verified token resolve through
 * the control database and the tenant directory; the cache is bounded and refreshed; every query
 * runs in a transaction whose `search_path` is the target schema, so pooled connections cannot
 * leak one org's search_path into another request.
 */
import { SQL } from "bun";
import type { ModuleDb, ModuleDbRecord, ModuleDbScope } from "@monaca/kernel";
import { decodeTypedId } from "./typed-id.ts";
import { PostgresModuleCapabilityReplayStore } from "./module-capability-replay.ts";

export class ModuleDbError extends Error {
  constructor(
    readonly code:
      | "MODULE_DB_UNAVAILABLE"
      | "MODULE_DB_SCOPE_NOT_FOUND"
      | "MODULE_DB_SCOPE_INACTIVE",
    message: string,
  ) {
    super(message);
    this.name = "ModuleDbError";
  }
}

export interface ModuleDbOptions {
  /** `MONACA_MODULE_DATABASE_URL`; must contain `{database}` exactly once. */
  readonly template: string;
  /** The control database the metadata lookup connects to, e.g. `monaca_control`. */
  readonly controlDatabase: string;
  readonly poolSize: number;
  readonly poolCache: number;
  readonly metadataTtlMs: number;
  /** Test seam: build a pool for a URL. Default: `new SQL({ url, max: poolSize })`. */
  readonly factory?: (url: string) => SQL;
  /** Test seam: monotonic clock for the metadata cache. */
  readonly now?: () => number;
}

export interface ModuleDbHandle extends ModuleDb {
  readonly replayStore: PostgresModuleCapabilityReplayStore;
  close(): Promise<void>;
}

interface TenantEntry {
  readonly dbName: string;
  readonly expiresAt: number;
}

interface OrgEntry {
  readonly schema: string;
  readonly expiresAt: number;
}

interface PoolEntry {
  readonly pool: SQL;
  users: number;
}

const DATABASE_PATTERN = /^mt_[a-z0-9]{4,10}$/;
const SCHEMA_PATTERN = /^org_[a-z0-9]{4,10}$/;
const IDENTIFIER_PATTERN = /^[a-z0-9_]+$/;
const CONTROL_DATABASE_PATTERN = /^[a-z_][a-z0-9_]*$/;

function quoteIdent(value: string): string {
  if (!IDENTIFIER_PATTERN.test(value)) {
    throw new Error(`refusing to use "${value}" as a SQL identifier`);
  }
  return `"${value}"`;
}

function assertOptions(options: ModuleDbOptions): void {
  if (options.template.split("{database}").length - 1 !== 1) {
    throw new Error("MONACA_MODULE_DATABASE_URL must contain {database} exactly once");
  }
  if (!CONTROL_DATABASE_PATTERN.test(options.controlDatabase)) {
    throw new Error(`MONACA_CONTROL_DB_NAME: "${options.controlDatabase}" is not a database name`);
  }
  for (const [name, value] of [
    ["MONACA_MODULE_DB_POOL_SIZE", options.poolSize],
    ["MONACA_MODULE_DB_POOL_CACHE", options.poolCache],
  ] as const) {
    if (!Number.isInteger(value) || value < 1) {
      throw new Error(`${name} must be a positive integer`);
    }
  }
  if (!Number.isInteger(options.metadataTtlMs) || options.metadataTtlMs < 0) {
    throw new Error("MONACA_MODULE_DB_METADATA_TTL_SECS must be a non-negative integer");
  }
}

export function createModuleDb(options: ModuleDbOptions): ModuleDbHandle {
  assertOptions(options);

  const now = options.now ?? Date.now;
  const poolForUrl =
    options.factory ?? ((url: string) => new SQL({ url, max: options.poolSize }));
  const control = poolForUrl(options.template.replace("{database}", options.controlDatabase));
  const replayStore = new PostgresModuleCapabilityReplayStore(control);

  const tenants = new Map<string, TenantEntry>();
  const orgs = new Map<string, OrgEntry>();
  const pools = new Map<string, PoolEntry>();

  function tenantPool(dbName: string): { pool: SQL; release: () => void } {
    const existing = pools.get(dbName);
    if (existing !== undefined) {
      // Re-insert so the oldest key is the least recently used one.
      pools.delete(dbName);
      pools.set(dbName, existing);
      existing.users += 1;
      return { pool: existing.pool, release: () => { existing.users -= 1; } };
    }

    const pool = poolForUrl(options.template.replace("{database}", dbName));
    const entry: PoolEntry = { pool, users: 1 };
    pools.set(dbName, entry);
    if (pools.size > options.poolCache) {
      const oldest = [...pools.entries()].find(([name, candidate]) => name !== dbName && candidate.users === 0);
      if (oldest !== undefined) {
        const [name, evicted] = oldest;
        pools.delete(name);
        void evicted.pool.close().catch(() => undefined);
      }
    }
    return { pool, release: () => { entry.users -= 1; } };
  }

  async function tenantFor(tenantId: string): Promise<TenantEntry> {
    const uuid = decodeTypedId(tenantId, "ten");
    const at = now();
    const cached = tenants.get(uuid);
    if (cached !== undefined && cached.expiresAt > at) return cached;

    const rows = await control.unsafe<{ db_name: string; state: string }[]>(
      "SELECT db_name, state FROM tenants WHERE id = $1::uuid",
      [uuid],
    );
    const row = rows[0];
    if (row === undefined) {
      throw new ModuleDbError("MODULE_DB_SCOPE_NOT_FOUND", `unknown tenant ${tenantId}`);
    }
    if (row.state !== "active") {
      throw new ModuleDbError("MODULE_DB_SCOPE_INACTIVE", `tenant ${tenantId} is ${row.state}`);
    }
    if (!DATABASE_PATTERN.test(row.db_name)) {
      throw new Error(`refusing tenant database name "${row.db_name}"`);
    }

    const entry = { dbName: row.db_name, expiresAt: at + options.metadataTtlMs };
    tenants.set(uuid, entry);
    return entry;
  }

  async function orgFor(tenant: TenantEntry, orgId: string): Promise<OrgEntry> {
    const uuid = decodeTypedId(orgId, "org");
    const key = `${tenant.dbName}:${uuid}`;
    const at = now();
    const cached = orgs.get(key);
    if (cached !== undefined && cached.expiresAt > at) return cached;

    const lease = tenantPool(tenant.dbName);
    let rows: { schema_name: string; state: string }[];
    try {
      rows = await lease.pool.unsafe<{ schema_name: string; state: string }[]>(
        "SELECT schema_name, state FROM tenant.organizations WHERE id = $1::uuid",
        [uuid],
      );
    } finally {
      lease.release();
    }
    const row = rows[0];
    if (row === undefined) {
      throw new ModuleDbError("MODULE_DB_SCOPE_NOT_FOUND", `unknown organization ${orgId}`);
    }
    if (row.state !== "active") {
      throw new ModuleDbError("MODULE_DB_SCOPE_INACTIVE", `organization ${orgId} is ${row.state}`);
    }
    if (!SCHEMA_PATTERN.test(row.schema_name)) {
      throw new Error(`refusing org schema name "${row.schema_name}"`);
    }

    const entry = { schema: row.schema_name, expiresAt: at + options.metadataTtlMs };
    orgs.set(key, entry);
    return entry;
  }

  return {
    replayStore,

    async request(request) {
      const tenant = await tenantFor(request.scope.tenantId);
      const schema =
        request.scope.kind === "tenant" ? "tenant" : (await orgFor(tenant, request.scope.orgId)).schema;
      const lease = tenantPool(tenant.dbName);
      const pool = lease.pool;
      try {
        const table = quoteIdent(request.table);
        const columns = (request.columns ?? []).map(quoteIdent);
        const filters = Object.entries(request.filters ?? {});
        const values = Object.entries(request.values ?? {});
        return await pool.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL search_path TO ${quoteIdent(schema)}`);
        const params: unknown[] = [];
        const where = filters.length === 0
          ? ""
          : ` WHERE ${filters.map(([column, value]) => (params.push(value), `${quoteIdent(column)} = $${params.length}`)).join(" AND ")}`;
        let sql: string;
        if (request.operation === "select") {
          if (!Number.isSafeInteger(request.limit) || request.limit === undefined || request.limit < 1 || request.limit > 1000) {
            throw new Error("module select limit must be an integer between 1 and 1000");
          }
          params.push(request.limit);
          sql = `SELECT ${(columns.length === 0 ? "*" : columns.join(", "))} FROM ${table}${where} ORDER BY 1 LIMIT $${params.length}`;
        } else if (request.operation === "insert") {
          if (values.length === 0) throw new Error("insert requires values");
          const names = values.map(([column]) => quoteIdent(column)).join(", ");
          const placeholders = values.map(([, value]) => (params.push(value), `$${params.length}`)).join(", ");
          sql = `INSERT INTO ${table} (${names}) VALUES (${placeholders}) RETURNING *`;
        } else if (request.operation === "update") {
          if (values.length === 0) throw new Error("update requires values");
          const assignments = values.map(([column, value]) => (params.push(value), `${quoteIdent(column)} = $${params.length}`)).join(", ");
          sql = `UPDATE ${table} SET ${assignments}${where} RETURNING *`;
        } else {
          sql = `DELETE FROM ${table}${where} RETURNING *`;
        }
        const rows = await tx.unsafe<ModuleDbRecord[]>(sql, params);
        return { rows, count: rows.length };
        });
      } finally {
        lease.release();
      }
    },

    async run<T>(scope: ModuleDbScope, fn: (tx: SQL) => Promise<T>): Promise<T> {
      const tenant = await tenantFor(scope.tenantId);
      const schema =
        scope.kind === "tenant" ? "tenant" : (await orgFor(tenant, scope.orgId)).schema;
      const lease = tenantPool(tenant.dbName);
      try {
        return await lease.pool.begin(async (tx) => {
        await tx.unsafe(`SET LOCAL search_path TO ${quoteIdent(schema)}`);
        return fn(tx);
        });
      } finally {
        lease.release();
      }
    },

    async close(): Promise<void> {
      replayStore.stopSweep();
      await Promise.all(
        [...pools.values()].map((entry) => entry.pool.close().catch(() => undefined)),
      );
      await control.close().catch(() => undefined);
      pools.clear();
      tenants.clear();
      orgs.clear();
    },
  };
}
