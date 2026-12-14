import { createHash } from "node:crypto";
import type { SQL } from "bun";

export interface ModuleCapabilityReplayStore {
  ready(): Promise<void>;
  /** True for exactly one consumer. Storage errors must propagate and prevent execution. */
  consume(module: string, nonce: string, expiresAt: number): Promise<boolean>;
  sweep(): Promise<void>;
}

/** Development adapter. Production uses the shared PostgreSQL uniqueness constraint. */
export class MemoryModuleCapabilityReplayStore implements ModuleCapabilityReplayStore {
  readonly #nonces = new Map<string, number>();

  async ready(): Promise<void> {}

  async consume(module: string, nonce: string, expiresAt: number): Promise<boolean> {
    await this.sweep();
    const key = `${module}:${nonce}`;
    if (expiresAt <= Date.now() / 1000 || this.#nonces.has(key)) return false;
    this.#nonces.set(key, expiresAt);
    return true;
  }

  async sweep(): Promise<void> {
    const now = Date.now() / 1000;
    for (const [key, expiry] of this.#nonces) if (expiry <= now) this.#nonces.delete(key);
  }
}

/** Reuses the module control pool. A claim commits before any module database operation. */
export class PostgresModuleCapabilityReplayStore implements ModuleCapabilityReplayStore {
  #sweeper: ReturnType<typeof setInterval> | undefined;

  constructor(private readonly sql: Pick<SQL, "unsafe">) {}

  async ready(): Promise<void> {
    const rows = await this.sql.unsafe<{ exists: boolean }[]>(
      `SELECT to_regclass('public.gateway_module_capabilities') IS NOT NULL
          AND to_regprocedure('public.claim_module_capability(text,text,timestamptz)') IS NOT NULL
          AND to_regprocedure('public.expire_module_capabilities()') IS NOT NULL AS exists`,
    );
    if (rows[0]?.exists !== true) throw new Error("module capability replay migration is not installed");
    const privileges = await this.sql.unsafe<{ allowed: boolean }[]>(
      `SELECT NOT has_table_privilege(current_user, 'public.gateway_module_capabilities', 'SELECT')
         AND NOT has_table_privilege(current_user, 'public.gateway_module_capabilities', 'INSERT')
         AND NOT has_table_privilege(current_user, 'public.gateway_module_capabilities', 'DELETE')
         AND NOT has_table_privilege(current_user, 'public.gateway_module_capabilities', 'UPDATE')
         AND NOT has_table_privilege(current_user, 'public.gateway_module_capabilities', 'TRUNCATE')
         AND has_function_privilege(current_user, 'public.claim_module_capability(text,text,timestamptz)', 'EXECUTE')
         AND has_function_privilege(current_user, 'public.expire_module_capabilities()', 'EXECUTE')
         AND c.relrowsecurity AND c.relforcerowsecurity AND NOT r.rolsuper AND NOT r.rolbypassrls AS allowed
       FROM pg_class c JOIN pg_roles r ON r.rolname = current_user
       WHERE c.oid = 'public.gateway_module_capabilities'::regclass`,
    );
    if (privileges[0]?.allowed !== true) throw new Error("module capability replay database grants are missing");
    this.#sweeper ??= setInterval(() => {
      void this.sweep().catch(() => console.error("module capability replay expiry cleanup failed"));
    }, 60_000).unref();
  }

  stopSweep(): void {
    if (this.#sweeper !== undefined) clearInterval(this.#sweeper);
    this.#sweeper = undefined;
  }

  async consume(module: string, nonce: string, expiresAt: number): Promise<boolean> {
    const hash = createHash("sha256").update(nonce).digest("hex");
    const rows = await this.sql.unsafe<{ claimed: boolean }[]>(
      "SELECT public.claim_module_capability($1, $2, to_timestamp($3)) AS claimed",
      [module, hash, expiresAt],
    );
    return rows[0]?.claimed === true;
  }

  async sweep(): Promise<void> {
    await this.sql.unsafe("SELECT public.expire_module_capabilities()");
  }
}
