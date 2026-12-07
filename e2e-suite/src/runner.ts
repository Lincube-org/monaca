import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { MockRegistry } from "../mocks/index.ts";
import { loadCapabilities, probeServerCapabilities, type ServerSurfaceProbe } from "./lib/capabilities.ts";
import { FixtureManager } from "./lib/fixture.ts";
import { CookieJar, HttpClient, createAssertHelper } from "./lib/http.ts";
import {
  AssertionFailureError,
  TestSkipError,
  type ExecutionMode,
  type FeatureId,
  type Milestone,
  type Report,
  type StepResult,
  type TestCase,
  type TestContext,
  type Tier,
} from "./lib/types.ts";

export interface RunnerFilterOptions {
  tiers?: Tier[];
  milestones?: Milestone[];
  features?: FeatureId[];
}

export interface RunnerOptions extends RunnerFilterOptions {
  baseUrl: string;
  tenant: string;
  org: string;
  adminSecret: string;
  consoleSecret: string;
  internalSecret: string;
  mode: ExecutionMode;
  mockPort: number;
  reportPath?: string;
  json?: boolean;
  dryRun?: boolean;
  explicitTenant?: boolean;
  tests?: TestCase[];
}

export function filterTests(tests: readonly TestCase[], filter: RunnerFilterOptions): TestCase[] {
  return tests.filter((tc) => {
    if (filter.tiers && filter.tiers.length > 0 && !filter.tiers.includes(tc.tier)) {
      return false;
    }
    if (filter.milestones && filter.milestones.length > 0 && !filter.milestones.includes(tc.milestone)) {
      return false;
    }
    if (filter.features && filter.features.length > 0 && !filter.features.includes(tc.featureId)) {
      return false;
    }
    return true;
  });
}

export function evaluateSkipReason(
  tc: TestCase,
  env: {
    mode: ExecutionMode;
    canProvisionCli: boolean;
    surface: ServerSurfaceProbe;
    hasMtlsCert: boolean;
  },
): string | null {
  const req = tc.requires;
  if (!req) return null;

  if (req.devOverrides && env.mode === "live-safe") {
    return "skipped in live-safe mode: requires MONACA_ENV=dev|ci server overrides";
  }
  if (req.cli && (env.mode === "live-safe" || !env.canProvisionCli)) {
    return env.mode === "live-safe"
      ? "skipped in live-safe mode: requires local monaca-server CLI"
      : "skipped: MONACA_SERVER_BIN and DB DSNs not configured";
  }
  if (req.gateway && !env.surface.hasGatewayBff && !env.surface.hasMcpDemo) {
    return "skipped: origin does not mount /bff/* or /mcp/demo";
  }
  if (req.mtls && !env.hasMtlsCert) {
    return "skipped: mTLS client certificate material not configured";
  }
  return null;
}

export async function writeReport(reportPath: string, report: Report): Promise<void> {
  await mkdir(dirname(reportPath), { recursive: true });
  await writeFile(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
}

export function formatConsoleReport(report: Report): string {
  const lines: string[] = [
    `Monaca E2E Suite (${report.mode}) — ${report.base_url} [tenant=${report.tenant}, org=${report.org}]`,
    `Status: ${report.ok ? "PASS" : "FAIL"} | Total: ${report.summary.total} | Passed: ${report.summary.passed} | Failed: ${report.summary.failed} | Skipped: ${report.summary.skipped} | Duration: ${report.duration_ms}ms`,
  ];
  if (report.error) {
    lines.push(`Error: ${report.error}`);
  }
  for (const step of report.steps) {
    if (step.status !== "pass") {
      lines.push(`  [${step.status.toUpperCase()}] ${step.id} (${step.featureId}/${step.milestone}/T${step.tier}): ${step.detail ?? ""}`);
    }
  }
  return lines.join("\n");
}

export async function runSuite(options: RunnerOptions): Promise<{ report: Report; exitCode: 0 | 1 }> {
  const startedAt = new Date();
  const startedMs = Date.now();
  const sourceTests = options.tests ?? [];
  const selected = filterTests(sourceTests, {
    tiers: options.tiers,
    milestones: options.milestones,
    features: options.features,
  });

  if (options.dryRun) {
    const steps: StepResult[] = selected.map((tc) => ({
      id: tc.id,
      name: tc.name,
      featureId: tc.featureId,
      reqId: tc.reqId,
      milestone: tc.milestone,
      tier: tc.tier,
      kind: tc.kind,
      status: "skip",
      ms: 0,
      detail: "dry-run",
    }));
    const report: Report = {
      base_url: options.baseUrl,
      tenant: options.tenant,
      org: options.org,
      mode: options.mode,
      started_at: startedAt.toISOString(),
      finished_at: new Date().toISOString(),
      duration_ms: Date.now() - startedMs,
      ok: true,
      summary: {
        total: steps.length,
        passed: 0,
        failed: 0,
        skipped: steps.length,
      },
      steps,
    };
    if (options.reportPath) {
      await writeReport(options.reportPath, report);
    }
    return { report, exitCode: 0 };
  }

  if (selected.length === 0) {
    const report: Report = {
      base_url: options.baseUrl,
      tenant: options.tenant,
      org: options.org,
      mode: options.mode,
      started_at: startedAt.toISOString(),
      finished_at: new Date().toISOString(),
      duration_ms: Date.now() - startedMs,
      ok: false,
      summary: { total: 0, passed: 0, failed: 0, skipped: 0 },
      steps: [],
      error: "No tests selected matching the provided filters",
    };
    if (options.reportPath) {
      await writeReport(options.reportPath, report);
    }
    return { report, exitCode: 1 };
  }

  const jar = new CookieJar();
  const http = new HttpClient(options.baseUrl, jar);
  const fixtures = new FixtureManager({
    baseUrl: options.baseUrl,
    tenant: options.tenant,
    org: options.org,
    adminSecret: options.adminSecret,
    consoleSecret: options.consoleSecret,
    internalSecret: options.internalSecret,
  });
  const mocks = new MockRegistry({ basePort: options.mockPort });
  const capabilities = await loadCapabilities();
  const assert = createAssertHelper();
  const steps: StepResult[] = [];
  let fatalError: string | undefined;

  try {
    // Provision ephemeral tenant when local binary + DBs exist and user did not force a specific tenant
    if (!options.explicitTenant && fixtures.canProvisionCliTenant()) {
      await fixtures.provisionIsolatedTenant();
    }

    const surface = await probeServerCapabilities(http, options.internalSecret);
    const hasMtlsCert = Boolean(process.env.MONACA_MTLS_CLIENT_CERT && process.env.MONACA_MTLS_CLIENT_KEY);

    for (const tc of selected) {
      const t0 = Date.now();
      const skipReason = evaluateSkipReason(tc, {
        mode: options.mode,
        canProvisionCli: fixtures.canProvisionCliTenant(),
        surface,
        hasMtlsCert,
      });
      if (skipReason) {
        steps.push({
          id: tc.id,
          name: tc.name,
          featureId: tc.featureId,
          reqId: tc.reqId,
          milestone: tc.milestone,
          tier: tc.tier,
          kind: tc.kind,
          status: "skip",
          ms: Date.now() - t0,
          detail: skipReason,
        });
        continue;
      }

      try {
        if (tc.requires?.mocks && tc.requires.mocks.length > 0) {
          for (const m of tc.requires.mocks) {
            await mocks.ensure(m);
          }
        }

        // Fresh cookie jar per test case for strict test isolation
        const testJar = new CookieJar();
        const testHttp = new HttpClient(options.baseUrl, testJar);
        const ctx: TestContext = {
          baseUrl: options.baseUrl,
          tenant: fixtures.tenant,
          org: fixtures.org,
          adminSecret: fixtures.effectiveAdminSecret,
          consoleSecret: options.consoleSecret,
          internalSecret: options.internalSecret,
          mode: options.mode,
          http: testHttp,
          fixtures,
          mocks,
          capabilities,
          skip(reason: string): never {
            throw new TestSkipError(reason);
          },
          assert,
        };

        await tc.run(ctx);
        steps.push({
          id: tc.id,
          name: tc.name,
          featureId: tc.featureId,
          reqId: tc.reqId,
          milestone: tc.milestone,
          tier: tc.tier,
          kind: tc.kind,
          status: "pass",
          ms: Date.now() - t0,
        });
      } catch (err) {
        if (err instanceof TestSkipError) {
          steps.push({
            id: tc.id,
            name: tc.name,
            featureId: tc.featureId,
            reqId: tc.reqId,
            milestone: tc.milestone,
            tier: tc.tier,
            kind: tc.kind,
            status: "skip",
            ms: Date.now() - t0,
            detail: err.message,
          });
        } else {
          const detail =
            err instanceof AssertionFailureError || err instanceof Error
              ? err.message
              : String(err);
          steps.push({
            id: tc.id,
            name: tc.name,
            featureId: tc.featureId,
            reqId: tc.reqId,
            milestone: tc.milestone,
            tier: tc.tier,
            kind: tc.kind,
            status: "fail",
            ms: Date.now() - t0,
            detail,
          });
        }
      } finally {
        if (mocks.started().length > 0) {
          await mocks.resetAll().catch(() => {});
        }
      }
    }
  } catch (err) {
    fatalError = err instanceof Error ? err.message : String(err);
  } finally {
    const cleanupErrs = await fixtures.cleanupAll();
    await mocks.stopAll().catch(() => {});
    if (cleanupErrs.length > 0) {
      const msg = cleanupErrs.map((e) => e.message).join("; ");
      fatalError = fatalError ? `${fatalError}; ${msg}` : msg;
    }
  }

  const passed = steps.filter((s) => s.status === "pass").length;
  const failed = steps.filter((s) => s.status === "fail").length;
  const skipped = steps.filter((s) => s.status === "skip").length;
  const ok = !fatalError && failed === 0 && steps.length > 0;

  const report: Report = {
    base_url: options.baseUrl,
    tenant: fixtures.tenant,
    org: fixtures.org,
    mode: options.mode,
    started_at: startedAt.toISOString(),
    finished_at: new Date().toISOString(),
    duration_ms: Date.now() - startedMs,
    ok,
    summary: {
      total: steps.length,
      passed,
      failed,
      skipped,
    },
    steps,
    ...(fatalError ? { error: fatalError } : {}),
  };

  if (options.reportPath) {
    await writeReport(options.reportPath, report);
  }
  return { report, exitCode: ok ? 0 : 1 };
}
