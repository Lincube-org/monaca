/**
 * Print the keys a locale has not translated yet.
 *
 * A partial translation is safe — `t()` falls back to English per key — but "safe" is not the same
 * as "done". This script is how the gap stays a number instead of a surprise on a user's screen.
 *
 *   bun scripts/i18n-coverage.ts        # summary per locale
 *   bun scripts/i18n-coverage.ts zh-CN  # the missing keys themselves
 */
import { zhCN } from "../apps/console/src/i18n.zh-CN";
import { messages } from "../apps/console/src/i18n";

type Dict = Record<string, unknown>;

function flatten(node: unknown, prefix = "", out: string[] = []): string[] {
  if (node !== null && typeof node === "object") {
    for (const [key, value] of Object.entries(node as Dict)) {
      flatten(value, prefix === "" ? key : `${prefix}.${key}`, out);
    }
  } else {
    out.push(prefix);
  }
  return out;
}

/** A code, an address, a product name: the same string in every language by definition. */
const SAME_IN_EVERY_LOCALE = new Set(["app.name"]);

const english = flatten(messages).filter((key) => !SAME_IN_EVERY_LOCALE.has(key));
const dictionaries: Record<string, unknown> = { "zh-CN": zhCN };
const wanted = process.argv[2];

let incomplete = 0;

for (const [name, dict] of Object.entries(dictionaries)) {
  const translated = new Set(flatten(dict));
  const missing = english.filter((key) => !translated.has(key));
  const percent = ((english.length - missing.length) / english.length) * 100;
  console.log(`${name}: ${english.length - missing.length}/${english.length} keys (${percent.toFixed(1)}%), ${missing.length} still English`);
  if (wanted === name) {
    for (const key of missing) console.log(`  ${key}`);
  }
  if (missing.length > 0) incomplete += 1;
}

// CI runs this with no arguments: a locale that falls behind English fails the build. A partial
// translation still renders (per-key fallback), which is exactly why it needs a gate — otherwise
// "80% done" quietly becomes the permanent state.
if (incomplete > 0 && wanted === undefined) process.exit(1);
