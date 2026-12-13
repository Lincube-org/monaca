#!/usr/bin/env bun
/*
 * bun scripts/check-boundaries.ts
 *
 * Enforces the product boundary in docs/adr/0019-one-product-three-surfaces.md: `apps/*` may
 * depend on `packages/*` and `modules/*`; nothing below `apps/` may depend on an app. The SDKs
 * are contract clients — `@monaca/sdk` must not pull the design system or a runtime adapter, and
 * `@monaca/ui` must not depend on any SDK. Without this gate a convenient import is enough to
 * turn one product into three.
 *
 * Exit codes: 0 clean, 1 boundary violation, 2 the workspace could not be read.
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");

type Kind = "app" | "package" | "module";

interface Workspace {
  readonly name: string;
  readonly kind: Kind;
  readonly deps: readonly string[];
}

const GROUPS: ReadonlyArray<readonly [string, Kind]> = [
  ["apps", "app"],
  ["packages", "package"],
  ["modules", "module"],
];

/** The three delivery surfaces ADR 0019 names. A missing one is a boundary failure, not a typo. */
const SURFACES = ["@monaca/auth-ui", "@monaca/console", "@monaca/gateway"] as const;

const SDK_FORBIDDEN: Record<string, true> = {
  "@monaca/ui": true,
  "@monaca/node": true,
  "@monaca/vue": true,
};
const UI_FORBIDDEN: Record<string, true> = {
  "@monaca/sdk": true,
  "@monaca/node": true,
  "@monaca/vue": true,
};
const ADAPTER_FORBIDDEN: Record<string, true> = { "@monaca/ui": true };

function readJson(path: string): Record<string, unknown> {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`could not read ${path}: ${message}\n`);
    process.exit(2);
  }
}

/** `dependencies` + `devDependencies`, narrowed to workspace edges. */
function dependencyNames(manifest: Record<string, unknown>): string[] {
  const names: string[] = [];
  for (const field of ["dependencies", "devDependencies"] as const) {
    const deps = manifest[field];
    if (deps === undefined || deps === null || typeof deps !== "object") continue;
    names.push(...Object.keys(deps as Record<string, unknown>));
  }
  return names.filter((name) => name.startsWith("@monaca/"));
}

const workspaces: Workspace[] = [];
for (const [group, kind] of GROUPS) {
  const base = join(ROOT, group);
  if (!existsSync(base)) continue;
  for (const entry of readdirSync(base)) {
    const dir = join(base, entry);
    const manifestPath = join(dir, "package.json");
    if (!statSync(dir).isDirectory() || !existsSync(manifestPath)) continue;
    const manifest = readJson(manifestPath);
    const name = manifest.name;
    if (typeof name !== "string" || name === "") {
      process.stderr.write(`${manifestPath}: missing package name\n`);
      process.exit(2);
    }
    workspaces.push({ name, kind, deps: dependencyNames(manifest) });
  }
}

const byName = new Map(workspaces.map((workspace) => [workspace.name, workspace]));
const violations = new Set<string>();

for (const workspace of workspaces) {
  for (const dep of workspace.deps) {
    const target = byName.get(dep);
    if (target === undefined) continue;
    // Nothing below apps/ may depend on an app: that would make the app a library and invert
    // the product boundary.
    const appInversion = workspace.kind !== "app" && target.kind === "app";
    const sdkLeak = workspace.name === "@monaca/sdk" && SDK_FORBIDDEN[dep] === true;
    const uiLeak = workspace.name === "@monaca/ui" && UI_FORBIDDEN[dep] === true;
    const adapterLeak =
      (workspace.name === "@monaca/node" || workspace.name === "@monaca/vue") &&
      ADAPTER_FORBIDDEN[dep] === true;
    if (appInversion || sdkLeak || uiLeak || adapterLeak) {
      violations.add(`${workspace.name} must not depend on ${dep}`);
    }
  }
}

for (const surface of SURFACES) {
  const workspace = byName.get(surface);
  if (workspace === undefined || workspace.kind !== "app") {
    process.stderr.write(`missing surface: ${surface} is not a workspace app\n`);
    process.exit(1);
  }
}

if (violations.size > 0) {
  for (const violation of [...violations].sort()) {
    process.stderr.write(`boundary: ${violation}\n`);
  }
  process.exit(1);
}

const packages = workspaces.filter((workspace) => workspace.kind === "package").length;
const apps = workspaces.filter((workspace) => workspace.kind === "app").length;
console.log(`boundaries ok: ${packages} packages, ${apps} apps`);
