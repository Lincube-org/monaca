/**
 * Print the keys a locale has not translated yet.
 *
 * A partial translation is safe — `t()` falls back to English per key — but "safe" is not the same
 * as "done". This script is how the gap stays a number instead of a surprise on a user's screen.
 *
 *   bun scripts/i18n-coverage.ts        # summary per locale
 *   bun scripts/i18n-coverage.ts zh-CN  # the missing keys themselves
 */
import { zhCN as consoleZh } from "../apps/console/src/i18n.zh-CN";
import { messages as consoleEn } from "../apps/console/src/i18n";
import { zhCN as authZh } from "../apps/auth-ui/src/i18n.zh-CN";
import { messages as authEn } from "../apps/auth-ui/src/i18n";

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

/** Both apps ship Chinese; each is gated separately so a gap names the app it is in. */
const apps: Record<string, { en: unknown; zh: unknown }> = {
  console: { en: consoleEn, zh: consoleZh },
  "auth-ui": { en: authEn, zh: authZh },
};
const wanted = process.argv[2];

let incomplete = 0;

for (const [app, dicts] of Object.entries(apps)) {
  const english = flatten(dicts.en).filter((key) => !SAME_IN_EVERY_LOCALE.has(key));
  const translated = new Set(flatten(dicts.zh));
  const missing = english.filter((key) => !translated.has(key));
  const percent = ((english.length - missing.length) / english.length) * 100;
  const label = app + " zh-CN";
  console.log(`${label}: ${english.length - missing.length}/${english.length} keys (${percent.toFixed(1)}%), ${missing.length} still English`);
  if (wanted === label) {
    for (const key of missing) console.log(`  ${key}`);
  }
  if (missing.length > 0) incomplete += 1;
}

// CI runs this with no arguments: a locale that falls behind English fails the build. A partial
// translation still renders (per-key fallback), which is exactly why it needs a gate — otherwise
// "80% done" quietly becomes the permanent state.
if (incomplete > 0 && wanted === undefined) process.exit(1);
