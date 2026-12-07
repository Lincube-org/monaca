import { startChinaMessagingMock } from "./china-messaging.ts";
import { startChinaSocialMock } from "./china-social.ts";
import { startKmsVaultMock } from "./kms-vault.ts";
import { startLdapMock } from "./ldap.ts";
import { startOtlpMock } from "./otlp.ts";
import { startReceiversMock } from "./receivers.ts";
import {
  DEFAULT_MOCK_PORTS,
  type MockHandle,
  type MockName,
  type MockStartOptions,
} from "./types.ts";

export {
  DEFAULT_MOCK_PORTS,
  type MockHandle,
  type MockName,
  type MockRequestRecord,
  type MockStartOptions,
} from "./types.ts";
export { startChinaSocialMock } from "./china-social.ts";
export { startChinaMessagingMock } from "./china-messaging.ts";
export { startKmsVaultMock } from "./kms-vault.ts";
export { startLdapMock } from "./ldap.ts";
export { startOtlpMock } from "./otlp.ts";
export { startReceiversMock } from "./receivers.ts";

const MOCK_OFFSET: Record<MockName, number> = {
  "china-social": 0,
  "china-messaging": 10,
  "kms-vault": 20,
  ldap: 30,
  otlp: 40,
  receivers: 50,
};

export const ALL_MOCKS: MockName[] = [
  "china-social",
  "china-messaging",
  "kms-vault",
  "ldap",
  "otlp",
  "receivers",
];

export function parseOnlyMockNames(raw: string): MockName[] {
  const names = raw
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (names.length === 0) {
    throw new Error(`--only requires at least one mock name (${ALL_MOCKS.join(", ")})`);
  }
  for (const n of names) {
    if (!ALL_MOCKS.includes(n as MockName)) {
      throw new Error(`Unknown mock name "${n}" in --only. Valid mocks: ${ALL_MOCKS.join(", ")}`);
    }
  }
  return names as MockName[];
}

export interface MockRegistryOptions {
  /**
   * Base port offset for standalone-style fixed ports.
   * Default `0` uses OS-assigned ephemeral ports (`port: 0`).
   * Passing `38510` assigns `38510, 38520, 38530, 38540/38541, 38550, 38560`.
   */
  basePort?: number;
}

export class MockRegistry {
  private readonly handles = new Map<MockName, MockHandle>();
  private readonly inflight = new Map<MockName, Promise<MockHandle>>();
  private readonly basePort: number;

  constructor(options: MockRegistryOptions = {}) {
    this.basePort = options.basePort ?? 0;
  }

  private optionsFor(name: MockName): MockStartOptions {
    if (this.basePort <= 0) {
      return { port: 0, controlPort: 0 };
    }
    const port = this.basePort + MOCK_OFFSET[name];
    return name === "ldap" ? { port, controlPort: port + 1 } : { port };
  }

  async ensure(name: MockName): Promise<MockHandle> {
    const existing = this.handles.get(name);
    if (existing) return existing;

    const pending = this.inflight.get(name);
    if (pending) return pending;

    const opts = this.optionsFor(name);
    const starter = async (): Promise<MockHandle> => {
      let handle: MockHandle;
      switch (name) {
        case "china-social":
          handle = await startChinaSocialMock(opts);
          break;
        case "china-messaging":
          handle = await startChinaMessagingMock(opts);
          break;
        case "kms-vault":
          handle = await startKmsVaultMock(opts);
          break;
        case "ldap":
          handle = await startLdapMock(opts);
          break;
        case "otlp":
          handle = await startOtlpMock(opts);
          break;
        case "receivers":
          handle = await startReceiversMock(opts);
          break;
        default: {
          const exhaustive: never = name;
          throw new Error(`Unknown mock name: ${String(exhaustive)}`);
        }
      }
      this.handles.set(name, handle);
      return handle;
    };

    const promise = starter().finally(() => {
      this.inflight.delete(name);
    });
    this.inflight.set(name, promise);
    return promise;
  }

  async startAll(names: MockName[] = ALL_MOCKS): Promise<Record<MockName, MockHandle>> {
    const startedList = await Promise.all(names.map((n) => this.ensure(n)));
    const record = {} as Record<MockName, MockHandle>;
    for (const h of startedList) {
      record[h.name] = h;
    }
    return record;
  }

  get(name: MockName): MockHandle | undefined {
    return this.handles.get(name);
  }

  started(): MockHandle[] {
    return Array.from(this.handles.values());
  }

  async resetAll(): Promise<void> {
    await Promise.all(Array.from(this.handles.values()).map((h) => h.reset()));
  }

  async stopAll(): Promise<void> {
    const all = Array.from(this.handles.values());
    this.handles.clear();
    await Promise.all(all.map((h) => h.stop()));
  }
}

if (import.meta.main) {
  let basePort = DEFAULT_MOCK_PORTS["china-social"];
  let only: MockName[] = ALL_MOCKS;

  for (let i = 0; i < process.argv.length; i++) {
    const arg = process.argv[i]!;
    if (arg === "--help" || arg === "-h") {
      console.log(`Usage: bun run mocks/index.ts [--mock-port <base=38510>] [--only china-social,ldap,...]`);
      process.exit(0);
    }
    if (arg === "--mock-port" && process.argv[i + 1]) {
      basePort = Number(process.argv[i + 1]);
      i++;
    } else if (arg.startsWith("--mock-port=")) {
      basePort = Number(arg.slice("--mock-port=".length));
    } else if (arg === "--only" && process.argv[i + 1]) {
      try {
        only = parseOnlyMockNames(process.argv[i + 1]!);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(2);
      }
      i++;
    } else if (arg.startsWith("--only=")) {
      try {
        only = parseOnlyMockNames(arg.slice("--only=".length));
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(2);
      }
    }
  }

  const registry = new MockRegistry({ basePort });
  await registry.startAll(only);
  const summary = registry.started().map((h) => ({
    name: h.name,
    baseUrl: h.baseUrl,
    port: h.port,
    controlUrl: h.controlUrl,
  }));
  console.log(JSON.stringify({ mocks: summary }, null, 2));
}
