import type { MockName, MockRegistry } from "../../mocks/index.ts";
import type { Capabilities } from "./capabilities.ts";
import type { FixtureManager } from "./fixture.ts";
import type { HttpClient, HttpResponse } from "./http.ts";

export type FeatureId =
  | "F01" | "F02" | "F03" | "F04" | "F05" | "F06" | "F07" | "F08"
  | "F09" | "F10" | "F11" | "F12" | "F13" | "F14" | "F15" | "F16"
  | "F17" | "F18" | "F19" | "F20" | "F21" | "F22" | "F23" | "F24"
  | "F25" | "F26" | "F27" | "F28" | "F29" | "F30" | "F31" | "F32"
  | "F33" | "F34" | "F35" | "F36" | "F37" | "F38" | "F39" | "F40"
  | "F41" | "F42" | "F43" | "F44" | "F45" | "F46" | "F47" | "F48";

export const ALL_FEATURE_IDS: readonly FeatureId[] = [
  "F01", "F02", "F03", "F04", "F05", "F06", "F07", "F08",
  "F09", "F10", "F11", "F12", "F13", "F14", "F15", "F16",
  "F17", "F18", "F19", "F20", "F21", "F22", "F23", "F24",
  "F25", "F26", "F27", "F28", "F29", "F30", "F31", "F32",
  "F33", "F34", "F35", "F36", "F37", "F38", "F39", "F40",
  "F41", "F42", "F43", "F44", "F45", "F46", "F47", "F48",
] as const;

export type Milestone = "M1" | "M2" | "M3" | "M4" | "M5";
export const MILESTONE_ORDER: readonly Milestone[] = ["M1", "M2", "M3", "M4", "M5"] as const;

export type Tier = 1 | 2 | 3 | 4;
export type ExecutionMode = "local-mocks" | "live-safe";
export type TestKind = "positive" | "negative";

export interface TestRequirements {
  mocks?: MockName[];
  devOverrides?: boolean;
  gateway?: boolean;
  cli?: boolean;
  mtls?: boolean;
}

export interface AssertHelper {
  ok(condition: unknown, message?: string): asserts condition;
  equal<T>(actual: T, expected: T, message?: string): void;
  notEqual<T>(actual: T, unexpected: T, message?: string): void;
  match(actual: string, pattern: RegExp, message?: string): void;
  includes(haystack: string, needle: string, message?: string): void;
  includesItem<T>(haystack: readonly T[], needle: T, message?: string): void;
  problem(res: HttpResponse, expectedStatus: number, expectedMonacaErrorCode?: string): Record<string, unknown>;
  tokenError(res: HttpResponse, expectedStatus: number, expectedErrorCode: string): Record<string, unknown>;
  bearerChallenge(res: HttpResponse, expectedStatus: 401 | 403, expectedErrorCode?: string, expectedScope?: string): void;
  throwsAsync(fn: () => Promise<unknown>, message?: string): Promise<Error>;
}

export interface TestContext {
  baseUrl: string;
  tenant: string;
  org: string;
  adminSecret: string;
  consoleSecret: string;
  internalSecret: string;
  mode: ExecutionMode;
  http: HttpClient;
  fixtures: FixtureManager;
  mocks: MockRegistry;
  capabilities: Capabilities;
  skip(reason: string): never;
  assert: AssertHelper;
}

export interface TestCase {
  id: string;
  name: string;
  featureId: FeatureId;
  reqId: string;
  milestone: Milestone;
  tier: Tier;
  kind: TestKind;
  requires?: TestRequirements;
  run: (ctx: TestContext) => Promise<void>;
}

export interface StepResult {
  id: string;
  name: string;
  featureId: FeatureId;
  reqId: string;
  milestone: Milestone;
  tier: Tier;
  kind: TestKind;
  status: "pass" | "fail" | "skip";
  ms: number;
  detail?: string;
}

export interface Report {
  base_url: string;
  tenant: string;
  org: string;
  mode: ExecutionMode;
  started_at: string;
  finished_at: string;
  duration_ms: number;
  ok: boolean;
  summary: {
    total: number;
    passed: number;
    failed: number;
    skipped: number;
  };
  steps: StepResult[];
  error?: string;
}

export class TestSkipError extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "TestSkipError";
  }
}

export class AssertionFailureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AssertionFailureError";
  }
}
