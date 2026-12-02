#!/usr/bin/env bun
/*
 * bun scripts/i18n-check.ts
 *
 * Guards `spec/i18n/en.json` against the hosted page's inline dictionary.
 *
 * Two consumers read the same strings: the server embeds `spec/i18n/*.json` with `include_str!` to
 * answer `GET /t/{tenant}/sign-in-copy`, and `apps/auth-ui` holds its dictionary as a typed object
 * so `MessageKey` stays an exhaustive union. Neither can be derived from the other without giving
 * up something — the page's keys must be literals for the type to be a union of them, and the
 * server cannot import TypeScript.
 *
 * So `en.json` is generated from the page and this script proves it still matches. Run it after
 * changing any user-visible string; `--write` regenerates the file.
 *
 * Exit codes: 0 clean, 1 drift, 2 the inputs could not be read.
 */

import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const EN_JSON = resolve(ROOT, "spec/i18n/en.json");
const I18N_TS = resolve(ROOT, "apps/auth-ui/src/i18n.ts");

type Flat = Record<string, string>;

/** Flatten the page's nested dictionary into the dotted keys the wire format uses. */
function flatten(value: unknown, prefix = ""): Flat {
  const out: Flat = {};
  if (value === null || typeof value !== "object") return out;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    const dotted = prefix === "" ? key : `${prefix}.${key}`;
    if (typeof child === "string") {
      out[dotted] = child;
    } else {
      Object.assign(out, flatten(child, dotted));
    }
  }
  return out;
}

async function main(): Promise<number> {
  const write = process.argv.includes("--write");

  let messages: unknown;
  try {
    const module = (await import(I18N_TS)) as { messages: unknown };
    messages = module.messages;
  } catch (err) {
    console.error(`could not load ${I18N_TS}: ${err instanceof Error ? err.message : err}`);
    return 2;
  }
  const fromPage = flatten(messages);

  let fromSpec: Flat;
  try {
    fromSpec = JSON.parse(await Bun.file(EN_JSON).text()) as Flat;
  } catch (err) {
    if (!write) {
      console.error(`could not read ${EN_JSON}: ${err instanceof Error ? err.message : err}`);
      return 2;
    }
    fromSpec = {};
  }

  if (write) {
    const sorted = Object.fromEntries(
      Object.keys(fromPage)
        .sort()
        .map((key) => [key, fromPage[key]]),
    );
    await Bun.write(EN_JSON, `${JSON.stringify(sorted, null, 2)}\n`);
    console.log(`wrote ${Object.keys(sorted).length} keys to spec/i18n/en.json`);
    return 0;
  }

  const pageKeys = Object.keys(fromPage);
  const specKeys = Object.keys(fromSpec);
  const missing = pageKeys.filter((key) => !(key in fromSpec));
  const extra = specKeys.filter((key) => !(key in fromPage));
  const changed = pageKeys.filter(
    (key) => key in fromSpec && fromSpec[key] !== fromPage[key],
  );

  if (missing.length === 0 && extra.length === 0 && changed.length === 0) {
    console.log(`spec/i18n/en.json matches the page (${pageKeys.length} keys)`);
    return 0;
  }

  console.error("spec/i18n/en.json has drifted from apps/auth-ui/src/i18n.ts");
  for (const key of missing.slice(0, 20)) console.error(`  missing in spec: ${key}`);
  for (const key of extra.slice(0, 20)) console.error(`  removed from page: ${key}`);
  for (const key of changed.slice(0, 20)) {
    console.error(`  changed: ${key}`);
    console.error(`    spec: ${JSON.stringify(fromSpec[key])}`);
    console.error(`    page: ${JSON.stringify(fromPage[key])}`);
  }
  console.error("run `bun scripts/i18n-check.ts --write` to regenerate");
  return 1;
}

process.exit(await main());
