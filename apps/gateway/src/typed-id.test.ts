import { describe, expect, test } from "bun:test";
import { decodeTypedId, encodeTypeIdSuffix } from "./typed-id.ts";

const UUID = "01920000-0000-7000-8000-0000000000aa";
const SUFFIX = encodeTypeIdSuffix(UUID);

describe("decodeTypedId", () => {
  test("round-trips an encoded UUID", () => {
    expect(decodeTypedId(`ten_${SUFFIX}`, "ten")).toBe(UUID);
  });

  test("rejects a wrong prefix", () => {
    expect(() => decodeTypedId(`org_${SUFFIX}`, "ten")).toThrow(/not a ten typed id/);
  });

  test("rejects a wrong length", () => {
    expect(() => decodeTypedId(`ten_${SUFFIX.slice(0, 25)}`, "ten")).toThrow(/not a ten typed id/);
  });

  test("rejects an invalid symbol", () => {
    // `u` is deliberately absent from Crockford base32.
    expect(() => decodeTypedId(`ten_${"u".repeat(26)}`, "ten")).toThrow(/not a ten typed id/);
  });

  test("rejects a suffix with the padding bits set", () => {
    expect(() => decodeTypedId(`ten_${"z".repeat(26)}`, "ten")).toThrow(/not a ten typed id/);
  });
});
