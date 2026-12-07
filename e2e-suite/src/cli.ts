import {
  ALL_FEATURE_IDS,
  MILESTONE_ORDER,
  type ExecutionMode,
  type FeatureId,
  type Milestone,
  type TestCase,
  type Tier,
} from "./lib/types.ts";
import { formatConsoleReport, runSuite } from "./runner.ts";
import { allTests } from "./tests/index.ts";

export interface ParsedCliArgs {
  help: boolean;
  baseUrl?: string;
  tiers?: Tier[];
  milestones?: Milestone[];
  features?: FeatureId[];
  mode: ExecutionMode;
  mockPort: number;
  tenant: string;
  org: string;
  explicitTenant: boolean;
  adminSecret: string;
  consoleSecret: string;
  internalSecret: string;
  reportPath: string;
  json: boolean;
  dryRun: boolean;
}

export class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliUsageError";
  }
}

export function normaliseBaseUrl(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new CliUsageError(`Invalid --base-url: "${raw}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new CliUsageError(`--base-url must use http:// or https://, got "${parsed.protocol}"`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${cleanPath}`;
}

function parseTiers(raw: string): Tier[] {
  if (raw === "all") return [1, 2, 3, 4];
  const out: Tier[] = [];
  for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const n = Number(part);
    if (n !== 1 && n !== 2 && n !== 3 && n !== 4) {
      throw new CliUsageError(`Invalid --tier "${part}" (expected 1|2|3|4|all)`);
    }
    if (!out.includes(n)) out.push(n);
  }
  if (out.length === 0) throw new CliUsageError("Empty --tier value");
  return out;
}

function parseMilestones(raw: string): Milestone[] {
  if (raw === "all") return [...MILESTONE_ORDER];
  const out: Milestone[] = [];
  for (const part of raw.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean)) {
    if (!MILESTONE_ORDER.includes(part as Milestone)) {
      throw new CliUsageError(`Invalid --milestone "${part}" (expected M1|M2|M3|M4|M5|all)`);
    }
    if (!out.includes(part as Milestone)) out.push(part as Milestone);
  }
  if (out.length === 0) throw new CliUsageError("Empty --milestone value");
  return out;
}

function parseFeatures(raw: string): FeatureId[] {
  const out: FeatureId[] = [];
  for (const part of raw.split(",").map((s) => s.trim().toUpperCase()).filter(Boolean)) {
    if (!ALL_FEATURE_IDS.includes(part as FeatureId)) {
      throw new CliUsageError(`Invalid --feature "${part}" (expected F01..F48)`);
    }
    if (!out.includes(part as FeatureId)) out.push(part as FeatureId);
  }
  if (out.length === 0) throw new CliUsageError("Empty --feature value");
  return out;
}

export function parseCliArgs(argv: readonly string[]): ParsedCliArgs {
  const result: ParsedCliArgs = {
    help: false,
    baseUrl: process.env.MONACA_E2E_BASE_URL,
    mode: "local-mocks",
    mockPort: 0,
    tenant: "demo",
    org: "acme",
    explicitTenant: false,
    adminSecret: process.env.MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET ?? "dev-admin-client-secret",
    consoleSecret: process.env.MONACA_CONSOLE_CLIENT_SECRET ?? "dev-console-client-secret",
    internalSecret: process.env.MONACA_INTERNAL_SECRET ?? "dev-internal-secret-change-me",
    reportPath: ".monaca/reports/e2e-suite.json",
    json: false,
    dryRun: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === "--help" || token === "-h") {
      result.help = true;
      continue;
    }
    if (token === "--json") {
      result.json = true;
      continue;
    }
    if (token === "--dry-run") {
      result.dryRun = true;
      continue;
    }
    if (!token.startsWith("--")) {
      throw new CliUsageError(`Unexpected positional argument: "${token}"`);
    }

    const eqIdx = token.indexOf("=");
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : undefined;
    const nextVal = (): string => {
      if (inlineVal !== undefined) return inlineVal;
      const val = argv[i + 1];
      if (val === undefined || val.startsWith("--")) {
        throw new CliUsageError(`Missing value for ${flag}`);
      }
      i++;
      return val;
    };

    switch (flag) {
      case "--base-url":
        result.baseUrl = normaliseBaseUrl(nextVal());
        break;
      case "--tier":
        result.tiers = parseTiers(nextVal());
        break;
      case "--milestone":
        result.milestones = parseMilestones(nextVal());
        break;
      case "--feature":
        result.features = parseFeatures(nextVal());
        break;
      case "--mode": {
        const m = nextVal();
        if (m !== "local-mocks" && m !== "live-safe") {
          throw new CliUsageError(`Invalid --mode "${m}" (expected local-mocks|live-safe)`);
        }
        result.mode = m;
        break;
      }
      case "--mock-port": {
        const p = Number(nextVal());
        if (!Number.isInteger(p) || p < 0 || p > 65535) {
          throw new CliUsageError(`Invalid --mock-port "${p}"`);
        }
        result.mockPort = p;
        break;
      }
      case "--tenant":
        result.tenant = nextVal();
        result.explicitTenant = true;
        break;
      case "--org":
        result.org = nextVal();
        break;
      case "--admin-secret":
        result.adminSecret = nextVal();
        break;
      case "--console-secret":
        result.consoleSecret = nextVal();
        break;
      case "--internal-secret":
        result.internalSecret = nextVal();
        break;
      case "--report":
        result.reportPath = nextVal();
        break;
      default:
        throw new CliUsageError(`Unknown option: ${flag}`);
    }
  }

  if (!result.help) {
    if (!result.baseUrl) {
      throw new CliUsageError("Missing required flag: --base-url <url>");
    }
    result.baseUrl = normaliseBaseUrl(result.baseUrl);
  }

  return result;
}

export function getHelpText(): string {
  return [
    "Usage: bun run e2e-suite/src/cli.ts --base-url <url> [options]",
    "",
    "Options:",
    "  --base-url <url>          Target Monaca origin (required unless --help)",
    "  --tier <1|2|3|4|all>      Test tier(s) to execute (default: all)",
    "  --milestone <M1..M5|all>  Milestone filter (default: all)",
    "  --feature <F01,F02>       Comma-separated feature IDs (F01..F48)",
    "  --mode <mode>             local-mocks | live-safe (default: local-mocks)",
    "  --mock-port <base>        Base port for local mocks (0 = ephemeral; 38510 standalone)",
    "  --tenant <slug>           Target tenant slug (default: demo)",
    "  --org <slug>              Target organization slug (default: acme)",
    "  --admin-secret <s>        monaca-admin client secret",
    "  --console-secret <s>      monaca-console client secret",
    "  --internal-secret <s>     X-Monaca-Internal-Secret",
    "  --report <path>           JSON report path (default: .monaca/reports/e2e-suite.json)",
    "  --json                    Print JSON report to stdout",
    "  --dry-run                 Validate args & list selected tests without executing",
    "  -h, --help                Show help",
  ].join("\n");
}

export async function runCli(
  argv: readonly string[],
  deps?: {
    tests?: TestCase[];
    stdout?: (line: string) => void;
    stderr?: (line: string) => void;
    skipReportWrite?: boolean;
  },
): Promise<0 | 1 | 2> {
  const out = deps?.stdout ?? ((s: string) => console.log(s));
  const errOut = deps?.stderr ?? ((s: string) => console.error(s));

  let parsed: ParsedCliArgs;
  try {
    parsed = parseCliArgs(argv);
  } catch (err) {
    errOut(err instanceof Error ? err.message : String(err));
    errOut(getHelpText());
    return 2;
  }

  if (parsed.help) {
    out(getHelpText());
    return 0;
  }

  const { report, exitCode } = await runSuite({
    baseUrl: parsed.baseUrl!,
    tiers: parsed.tiers,
    milestones: parsed.milestones,
    features: parsed.features,
    mode: parsed.mode,
    mockPort: parsed.mockPort,
    tenant: parsed.tenant,
    org: parsed.org,
    explicitTenant: parsed.explicitTenant,
    adminSecret: parsed.adminSecret,
    consoleSecret: parsed.consoleSecret,
    internalSecret: parsed.internalSecret,
    reportPath: deps?.skipReportWrite ? undefined : parsed.reportPath,
    json: parsed.json,
    dryRun: parsed.dryRun,
    tests: deps?.tests ?? allTests,
  });

  if (parsed.json) {
    out(JSON.stringify(report, null, 2));
  } else {
    out(formatConsoleReport(report));
  }

  return exitCode;
}

if (import.meta.main) {
  const code = await runCli(process.argv.slice(2));
  process.exit(code);
}
