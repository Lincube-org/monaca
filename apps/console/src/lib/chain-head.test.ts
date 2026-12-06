import { describe, expect, test } from "bun:test";

import { chainHeadFingerprint } from "./chain-head";

const HEAD = "4024b89039ebd31f1b2c371bdcae67227240223085ce7b8b921c5ddd7582bdbc";

describe("chainHeadFingerprint", () => {
  test("names the chain, its position, and the leading bytes of the head", () => {
    expect(chainHeadFingerprint("demo", 417, HEAD)).toBe("demo#417:4024b89039ebd31f");
  });

  test("the same chain at the same position always reads the same", () => {
    expect(chainHeadFingerprint("acme", 9, HEAD)).toBe(chainHeadFingerprint("acme", 9, HEAD));
  });

  test("it refuses anything that is not a digest", () => {
    // An anchor built from something that is not a digest anchors nothing, so this must not
    // quietly truncate a shorter string into a plausible-looking fingerprint.
    expect(() => chainHeadFingerprint("demo", 1, "4024b890")).toThrow();
    expect(() => chainHeadFingerprint("demo", 1, HEAD.toUpperCase())).toThrow();
  });
});
