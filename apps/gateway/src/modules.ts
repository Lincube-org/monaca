/**
 * The modules this gateway hosts, in one place.
 *
 * `apps/gateway/src/index.ts` registers this list and `scripts/module-manifest.ts` emits the same
 * modules' migrations into `spec/modules.json`, so the runtime and the DDL executor cannot drift.
 */
import type { Module } from "@monaca/kernel";
import { mcpDemoModule } from "@monaca/module-mcp-demo";

export const modules: readonly Module[] = [mcpDemoModule];
