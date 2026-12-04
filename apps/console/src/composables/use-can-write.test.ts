import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

/// R7-02: every page that can change something must take its write permission from `useCanWrite`
/// and wire it to at least one control. The rule is checked against the source rather than a mounted
/// component because the console's test setup has no DOM: a page that forgets the guard cannot be
/// caught by rendering, but it can be caught here.
const PAGES = join(import.meta.dir, "..", "pages");

const files = readdirSync(PAGES).filter((name) => name.endsWith(".vue"));

const pages = files.map((name) => ({
  name,
  source: readFileSync(join(PAGES, name), "utf8"),
}));

/// A page mutates when it calls a mutation hook's `mutateAsync`.
const mutating = pages.filter((page) => page.source.includes("mutateAsync"));

describe("R7-02 read-only guards", () => {
  test("the scan actually sees pages", () => {
    expect(pages.length).toBeGreaterThan(15);
    expect(mutating.length).toBeGreaterThan(10);
  });

  test("every mutating page takes its permission from a shared predicate", () => {
    // Two shared forms are allowed: the composable, or `canWriteManagement` from lib/audit-filters.
    // What is not allowed is a page deciding on its own what "may write" means.
    const missing = mutating
      .filter(
        (page) =>
          !page.source.includes("useCanWrite") && !page.source.includes("canWriteManagement"),
      )
      .map((page) => page.name);
    expect(missing).toEqual([]);
  });

  test("every mutating page disables at least one control from it", () => {
    const missing = mutating
      .filter((page) => !page.source.includes(':disabled="!canWrite'))
      .map((page) => page.name);
    expect(missing).toEqual([]);
  });

  test("a read-only caller can still read", () => {
    // Disabling a refresh/refetch control would take away reading as well as writing — the guard
    // is about mutations. This caught exactly that mistake once; it must not come back.
    const blocked = pages
      .filter((page) => /:disabled="!canWrite"[^>]*@click="[^"]*refetch\(/.test(page.source))
      .map((page) => page.name);
    expect(blocked).toEqual([]);
  });

  test("no page re-implements the tier check inline", () => {
    // The five copied lines are what let the guard drift page by page in the first place.
    const duplicated = pages
      .filter((page) => page.source.includes('tier === "write" || tier === "full"'))
      .map((page) => page.name);
    expect(duplicated).toEqual([]);
  });
});
