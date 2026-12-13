#!/usr/bin/env bun
/*
 * bun scripts/module-manifest.ts [--check]
 *
 * Emits `spec/modules.json`: the module-owned SQL migrations the Rust migrator applies. Rust is
 * the only DDL executor, so it needs a stable, committed input; the gateway needs the same module
 * list at runtime. This script is the bridge between `apps/gateway/src/modules.ts` and the Rust
 * `include_str!`.
 *
 * `--check` fails when the committed manifest is stale; CI runs it so a migration cannot be
 * written in TypeScript and silently missed by `monaca-server migrate`.
 *
 * Exit codes: 0 current (or written), 1 stale, 2 the registry could not be loaded.
 */

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import type { ModuleManifest, ModuleMigration } from "../packages/kernel/src/module.ts";

const ROOT = resolve(import.meta.dir, "..");
const OUT = resolve(ROOT, "spec/modules.json");

interface ManifestMigration {
  readonly version: number;
  readonly description: string;
  readonly scope: "org" | "tenant";
  readonly sql: string;
}

interface ManifestModule {
  readonly name: string;
  readonly table_prefix: string;
  readonly migrations: readonly ManifestMigration[];
}

interface Manifest {
  readonly modules: readonly ManifestModule[];
}

interface LoadedRegistry {
  readonly modules: readonly ModuleManifest[];
  readonly moduleTablePrefix: (name: string) => string;
}

async function loadRegistry(): Promise<LoadedRegistry> {
  const [{ modules }, { moduleTablePrefix }] = await Promise.all([
    import("../apps/gateway/src/modules.ts"),
    import("../packages/kernel/src/module.ts"),
  ]);
  return { modules, moduleTablePrefix };
}

function migration(entry: ModuleMigration): ManifestMigration {
  return {
    version: entry.version,
    description: entry.description,
    scope: entry.scope ?? "org",
    sql: entry.sql,
  };
}

function build(modules: readonly ModuleManifest[], tablePrefix: (name: string) => string): Manifest {
  return {
    modules: [...modules]
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      .map((module) => ({
        name: module.name,
        table_prefix: tablePrefix(module.name),
        migrations: (module.migrations ?? []).map(migration),
      })),
  };
}

async function main(): Promise<number> {
  const check = process.argv.includes("--check");

  let loaded: LoadedRegistry;
  try {
    loaded = await loadRegistry();
  } catch (error) {
    process.stderr.write(
      `could not load the module registry: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    return 2;
  }

  const manifest = build(loaded.modules, loaded.moduleTablePrefix);
  const text = `${JSON.stringify(manifest, null, 2)}\n`;
  const migrations = manifest.modules.reduce((sum, module) => sum + module.migrations.length, 0);

  if (check) {
    const current = existsSync(OUT) ? readFileSync(OUT, "utf8") : "";
    if (current !== text) {
      process.stderr.write("spec/modules.json is stale; run bun run modules:manifest\n");
      return 1;
    }
    console.log(`spec/modules.json is current: ${manifest.modules.length} modules, ${migrations} migrations`);
    return 0;
  }

  writeFileSync(OUT, text);
  console.log(`wrote spec/modules.json: ${manifest.modules.length} modules, ${migrations} migrations`);
  return 0;
}

process.exit(await main());
