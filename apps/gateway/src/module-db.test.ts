import { describe, expect, test } from "bun:test";
import type { SQL } from "bun";
import { createModuleDb, ModuleDbError, type ModuleDbOptions } from "./module-db.ts";
import { encodeTypeIdSuffix } from "./typed-id.ts";

const UUID_A = "01920000-0000-7000-8000-000000000001";
const UUID_B = "01920000-0000-7000-8000-000000000002";
const UUID_ORG = "01920000-0000-7000-8000-0000000000a1";
const TENANT_A = `ten_${encodeTypeIdSuffix(UUID_A)}`;
const TENANT_B = `ten_${encodeTypeIdSuffix(UUID_B)}`;
const ORG_A = `org_${encodeTypeIdSuffix(UUID_ORG)}`;

interface FakePool {
  readonly url: string;
  readonly statements: string[];
  readonly closed: boolean;
  unsafe: (query: string, values?: unknown[]) => Promise<unknown[]>;
  begin: <T>(
    fn: (tx: { unsafe: (query: string, values?: unknown[]) => Promise<unknown[]> }) => Promise<T>,
  ) => Promise<T>;
  close: () => Promise<void>;
}

interface Harness {
  readonly options: ModuleDbOptions;
  readonly controlCalls: string[];
  readonly pools: FakePool[];
  setTenantState(state: string): void;
  setNow(value: number): void;
}

function harness(overrides: Partial<ModuleDbOptions> = {}): Harness {
  const controlCalls: string[] = [];
  const pools: FakePool[] = [];
  const tenants = new Map<string, { db_name: string; state: string }>([
    [UUID_A, { db_name: "mt_aaaa1111", state: "active" }],
    [UUID_B, { db_name: "mt_bbbb2222", state: "active" }],
  ]);
  const orgs = new Map<string, { schema_name: string; state: string }>([
    [UUID_ORG, { schema_name: "org_acme", state: "active" }],
  ]);
  let now = 1_000;

  const factory = (url: string): SQL => {
    const statements: string[] = [];
    let closed = false;
    const created: FakePool = {
      url,
      get statements() {
        return statements;
      },
      get closed() {
        return closed;
      },
      unsafe: async () => [],
      begin: async (fn) =>
        fn({
          unsafe: async (query) => {
            statements.push(query);
            return [];
          },
        }),
      close: async () => {
        closed = true;
      },
    };

    if (url.includes("monaca_control")) {
      created.unsafe = async (query, values) => {
        if (!query.includes("FROM tenants")) return [];
        const uuid = String(values?.[0]);
        controlCalls.push(uuid);
        const row = tenants.get(uuid);
        return row === undefined ? [] : [row];
      };
    } else {
      created.unsafe = async (query, values) => {
        if (!query.includes("tenant.organizations")) return [];
        const row = orgs.get(String(values?.[0]));
        return row === undefined ? [] : [row];
      };
    }

    pools.push(created);
    return created as unknown as SQL;
  };

  const options: ModuleDbOptions = {
    template: "postgres://monaca_module@test/{database}",
    controlDatabase: "monaca_control",
    poolSize: 2,
    poolCache: 2,
    metadataTtlMs: 60_000,
    factory,
    now: () => now,
    ...overrides,
  };

  return {
    options,
    controlCalls,
    pools,
    setTenantState(state) {
      const row = tenants.get(UUID_A);
      if (row !== undefined) row.state = state;
    },
    setNow(value) {
      now = value;
    },
  };
}

describe("createModuleDb", () => {
  test("requires exactly one {database} placeholder", () => {
    const missing = harness({ template: "postgres://host/monaca_control" });
    expect(() => createModuleDb(missing.options)).toThrow(/\{database\}/);

    const twice = harness({ template: "postgres://host/{database}/{database}" });
    expect(() => createModuleDb(twice.options)).toThrow(/\{database\}/);
  });

  test("rejects a typed id with the wrong prefix", async () => {
    const db = createModuleDb(harness().options);
    const wrong = `org_${encodeTypeIdSuffix(UUID_A)}`;
    await expect(db.run({ kind: "tenant", tenantId: wrong }, async () => 1)).rejects.toThrow(
      /ten typed id/,
    );
  });

  test("runs a tenant query in a transaction", async () => {
    const db = createModuleDb(harness().options);
    await expect(db.run({ kind: "tenant", tenantId: TENANT_A }, async () => "ok")).resolves.toBe(
      "ok",
    );
  });

  test("sets the org schema on the transaction", async () => {
    const h = harness();
    const db = createModuleDb(h.options);
    const result = await db.run(
      { kind: "org", tenantId: TENANT_A, orgId: ORG_A },
      async (tx) => {
        await tx.unsafe("SELECT 1");
        return "ok";
      },
    );
    expect(result).toBe("ok");
    const tenantPool = h.pools.find((pool) => pool.url.endsWith("mt_aaaa1111"));
    expect(tenantPool?.statements).toContain('SET LOCAL search_path TO "org_acme"');
  });

  test("reports an inactive tenant", async () => {
    const h = harness();
    const db = createModuleDb(h.options);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    h.setTenantState("suspended");
    h.setNow(1_000_000);

    const error = await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1).catch(
      (caught: unknown) => caught,
    );
    expect(error).toBeInstanceOf(ModuleDbError);
    expect((error as ModuleDbError).code).toBe("MODULE_DB_SCOPE_INACTIVE");
  });

  test("caches tenant metadata until the TTL expires", async () => {
    const h = harness();
    const db = createModuleDb(h.options);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    const first = h.controlCalls.length;

    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    expect(h.controlCalls.length).toBe(first);

    h.setNow(1_000 + 60_001);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    expect(h.controlCalls.length).toBe(first + 1);
  });

  test("evicts and closes the least recently used tenant pool", async () => {
    const h = harness({ poolCache: 1 });
    const db = createModuleDb(h.options);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    await db.run({ kind: "tenant", tenantId: TENANT_B }, async () => 2);

    expect(h.pools.find((pool) => pool.url.endsWith("mt_aaaa1111"))?.closed).toBe(true);
    expect(h.pools.find((pool) => pool.url.endsWith("mt_bbbb2222"))?.closed).toBe(false);
  });

  test("does not close a pool while a transaction is still in flight", async () => {
    const h = harness({ poolCache: 1 });
    const db = createModuleDb(h.options);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => "seed");
    const first = h.pools.find((pool) => pool.url.endsWith("mt_aaaa1111"));
    let release!: () => void;
    const blocked = new Promise<void>((resolve) => { release = resolve; });
    const originalBegin = first?.begin;
    if (first === undefined || originalBegin === undefined) throw new Error("first pool missing");
    first.begin = async (fn) => {
      await blocked;
      return originalBegin(fn);
    };

    const inFlight = db.run({ kind: "tenant", tenantId: TENANT_A }, async () => "first");
    await Promise.resolve();
    await db.run({ kind: "tenant", tenantId: TENANT_B }, async () => "second");
    expect(first.closed).toBe(false);
    release();
    await expect(inFlight).resolves.toBe("first");
  });

  test("closes every pool", async () => {
    const h = harness();
    const db = createModuleDb(h.options);
    await db.run({ kind: "tenant", tenantId: TENANT_A }, async () => 1);
    await db.close();
    expect(h.pools.every((pool) => pool.closed)).toBe(true);
  });
});
