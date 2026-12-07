import type { TestCase } from "../lib/types.ts";
import { tests as tier1M1 } from "./tier1/m1_baseline.ts";
import { tests as tier1M2 } from "./tier1/m2_batch_no.ts";
import { tests as tier1M3 } from "./tier1/m3_batch_q.ts";
import { tests as tier1M4 } from "./tier1/m4_batch_p.ts";
import { tests as tier1M5 } from "./tier1/m5_batch_r.ts";
import { tests as tier2M1 } from "./tier2/m1_baseline.ts";
import { tests as tier2M2 } from "./tier2/m2_batch_no.ts";
import { tests as tier2M3 } from "./tier2/m3_batch_q.ts";
import { tests as tier2M4 } from "./tier2/m4_batch_p.ts";
import { tests as tier2M5 } from "./tier2/m5_batch_r.ts";
import { tests as tier3AuthPolicy } from "./tier3/pairwise_auth_policy.ts";
import { tests as tier3AgentOps } from "./tier3/pairwise_agent_ops.ts";
import { tests as tier4IamAgent } from "./tier4/scenarios_iam_agent.ts";
import { tests as tier4EnterpriseOps } from "./tier4/scenarios_enterprise_ops.ts";

/**
 * Unified test registry for Monaca opaque-box E2E tests (Tiers 1–4).
 */
export const allTests: TestCase[] = [
  ...tier1M1,
  ...tier1M2,
  ...tier1M3,
  ...tier1M4,
  ...tier1M5,
  ...tier2M1,
  ...tier2M2,
  ...tier2M3,
  ...tier2M4,
  ...tier2M5,
  ...tier3AuthPolicy,
  ...tier3AgentOps,
  ...tier4IamAgent,
  ...tier4EnterpriseOps,
];

export function getAllTests(): TestCase[] {
  return [...allTests];
}
