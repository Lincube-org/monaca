import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type { HttpClient } from "./http.ts";

export const PROTECTED_EMAILS = new Set(["admin@demo.localhost"]);
export const PROTECTED_CLIENTS = new Set(["monaca-admin", "monaca-console"]);

export interface ProvisionedTenantInfo {
  slug: string;
  org: string;
  adminEmail: string;
  adminPassword: string;
  adminClientId: string;
  adminClientSecret: string;
  loginClientId: string;
  loginRedirectUri: string;
}

export interface FixtureManagerOptions {
  baseUrl: string;
  tenant: string;
  org: string;
  adminSecret: string;
  consoleSecret: string;
  internalSecret: string;
  runId?: string;
  serverBin?: string;
  controlDbUrl?: string;
  adminDbUrl?: string;
}

export class FixtureManager {
  readonly runId: string;
  readonly baseUrl: string;
  readonly defaultTenant: string;
  readonly defaultOrg: string;
  readonly adminSecret: string;
  readonly consoleSecret: string;
  readonly internalSecret: string;
  readonly serverBin?: string;
  readonly controlDbUrl?: string;
  readonly adminDbUrl?: string;

  private activeTenant: string;
  private activeOrg: string;
  private activeAdminSecret: string;
  private provisionedTenant?: ProvisionedTenantInfo;
  private readonly cleanups: Array<{ label: string; fn: () => Promise<void> }> = [];

  constructor(opts: FixtureManagerOptions) {
    this.runId = opts.runId ?? `${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 6)}`;
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.defaultTenant = opts.tenant;
    this.defaultOrg = opts.org;
    this.activeTenant = opts.tenant;
    this.activeOrg = opts.org;
    this.adminSecret = opts.adminSecret;
    this.activeAdminSecret = opts.adminSecret;
    this.consoleSecret = opts.consoleSecret;
    this.internalSecret = opts.internalSecret;
    this.serverBin = opts.serverBin ?? FixtureManager.detectServerBin();
    this.controlDbUrl = opts.controlDbUrl ?? process.env.MONACA_CONTROL_DATABASE_URL;
    this.adminDbUrl = opts.adminDbUrl ?? process.env.MONACA_ADMIN_DATABASE_URL;
  }

  static detectServerBin(): string | undefined {
    if (process.env.MONACA_SERVER_BIN) return process.env.MONACA_SERVER_BIN;
    const exe = process.platform === "win32" ? "monaca-server.exe" : "monaca-server";
    const candidate = resolve(import.meta.dir, "../../../.monaca/bin", exe);
    return existsSync(candidate) ? candidate : undefined;
  }

  get tenant(): string {
    return this.activeTenant;
  }

  get org(): string {
    return this.activeOrg;
  }

  get effectiveAdminSecret(): string {
    return this.activeAdminSecret;
  }

  canProvisionCliTenant(): boolean {
    return Boolean(this.serverBin && existsSync(this.serverBin) && this.controlDbUrl && this.adminDbUrl);
  }

  prefix(label: string): string {
    const safe = label.toLowerCase().replace(/[^a-z0-9-]/g, "-");
    return `suite-${this.runId}-${safe}`;
  }

  email(label: string): string {
    return `${this.prefix(label)}@e2e.test`;
  }

  username(label: string): string {
    const safe = label.toLowerCase().replace(/[^a-z0-9_]/g, "_");
    const runSafe = this.runId.replace(/[^a-z0-9_]/gi, "_");
    return `suite_${runSafe}_${safe}`;
  }

  assertNotProtected(identifier: string): void {
    const normalized = identifier.trim().toLowerCase();
    if (PROTECTED_EMAILS.has(normalized) || PROTECTED_CLIENTS.has(normalized)) {
      throw new Error(`Refusing to mutate protected bootstrap identity "${identifier}"`);
    }
  }

  registerCleanup(label: string, fn: () => Promise<void>): void {
    this.cleanups.push({ label, fn });
  }

  async withSnapshot<T>(
    opts: {
      label: string;
      get: () => Promise<T>;
      restore: (snapshot: T) => Promise<void>;
    },
    fn: (snapshot: T) => Promise<void>,
  ): Promise<void> {
    const snapshot = await opts.get();
    try {
      await fn(snapshot);
    } finally {
      await opts.restore(snapshot);
    }
  }

  async runTenantCli(args: string[]): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    if (!this.serverBin) {
      throw new Error("MONACA_SERVER_BIN is not configured");
    }
    const proc = Bun.spawn([this.serverBin, ...args], {
      stdout: "pipe",
      stderr: "pipe",
      env: {
        ...process.env,
        ...(this.controlDbUrl ? { MONACA_CONTROL_DATABASE_URL: this.controlDbUrl } : {}),
        ...(this.adminDbUrl ? { MONACA_ADMIN_DATABASE_URL: this.adminDbUrl } : {}),
      },
    });
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return { exitCode, stdout, stderr };
  }

  async provisionIsolatedTenant(): Promise<ProvisionedTenantInfo | null> {
    if (!this.canProvisionCliTenant()) {
      return null;
    }
    // slug limit: [a-z0-9][a-z0-9-]{1,30} (max 31 chars)
    const rawSlug = `suite-${this.runId}`.toLowerCase().replace(/[^a-z0-9-]/g, "");
    const slug = rawSlug.slice(0, 30);
    const adminEmail = `admin-${slug}@e2e.test`;
    const adminPassword = `P@ss-${crypto.randomUUID()}`;
    const adminClientSecret = `sec-${crypto.randomUUID()}`;

    const res = await this.runTenantCli([
      "tenant",
      "create",
      "--slug",
      slug,
      "--admin-email",
      adminEmail,
      "--admin-password",
      adminPassword,
      "--admin-client-secret",
      adminClientSecret,
    ]);
    if (res.exitCode !== 0) {
      throw new Error(`monaca-server tenant create failed (${res.exitCode}): ${res.stderr || res.stdout}`);
    }

    const info: ProvisionedTenantInfo = {
      slug,
      org: "acme",
      adminEmail,
      adminPassword,
      adminClientId: "monaca-admin",
      adminClientSecret,
      loginClientId: "e2e-login",
      loginRedirectUri: "http://localhost:5173/bff/callback",
    };

    this.provisionedTenant = info;
    this.activeTenant = slug;
    this.activeOrg = "acme";
    this.activeAdminSecret = adminClientSecret;

    // Monaca CLI supports `tenant archive` (there is no `tenant delete`).
    this.registerCleanup(`archive tenant ${slug}`, async () => {
      const arch = await this.runTenantCli(["tenant", "archive", "--slug", slug]);
      if (arch.exitCode !== 0) {
        throw new Error(`monaca-server tenant archive failed: ${arch.stderr || arch.stdout}`);
      }
    });

    return info;
  }

  async getAdminToken(http: HttpClient, scope = "monaca:admin"): Promise<string> {
    const basic = btoa(`monaca-admin:${this.activeAdminSecret}`);
    const res = await http.postForm(
      `/t/${this.activeTenant}/oauth2/token`,
      {
        grant_type: "client_credentials",
        scope,
        resource: `${this.baseUrl}/v1`,
      },
      {
        useJar: false,
        headers: {
          authorization: `Basic ${basic}`,
        },
      },
    );
    if (res.status !== 200 || !res.json || typeof (res.json as { access_token?: unknown }).access_token !== "string") {
      throw new Error(`Failed to fetch admin token (${res.status}): ${res.text}`);
    }
    return (res.json as { access_token: string }).access_token;
  }

  getProvisionedInfo(): ProvisionedTenantInfo | undefined {
    return this.provisionedTenant;
  }

  async cleanupAll(): Promise<Error[]> {
    const errors: Error[] = [];
    while (this.cleanups.length > 0) {
      const item = this.cleanups.pop()!;
      try {
        await item.fn();
      } catch (err) {
        errors.push(
          err instanceof Error
            ? new Error(`[cleanup ${item.label}] ${err.message}`)
            : new Error(`[cleanup ${item.label}] ${String(err)}`),
        );
      }
    }
    return errors;
  }
}
