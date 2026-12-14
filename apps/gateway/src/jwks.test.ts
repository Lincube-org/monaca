import { afterEach, describe, expect, test } from "bun:test";
import { createVerifierSlot, silentLogger, type VerifiedToken } from "@monaca/kernel";
import { createJwksSyncer, type CoreVerifier } from "./jwks.ts";

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

class FakeVerifier implements CoreVerifier {
  readonly keys = new Map<string, string>();
  readonly removed: string[] = [];
  throwOnRemove = false;

  setKeys(issuer: string, jwksJson: string): void {
    this.keys.set(issuer, jwksJson);
  }

  removeKeys(issuer: string): void {
    this.removed.push(issuer);
    if (this.throwOnRemove) throw new Error("simulated native cleanup failure");
    this.keys.delete(issuer);
  }

  verifyAccessToken(_token: string, _expect: { issuer: string; audience: string }): VerifiedToken {
    throw new Error("not used in this test");
  }
}

function response(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

describe("JWKS tenant lifecycle", () => {
  test("retires a tenant without blocking the remaining sync", async () => {
    const verifier = new FakeVerifier();
    const slot = createVerifierSlot();
    let round = 0;
    const fakeFetch = async (input: string | URL | Request): Promise<Response> => {
      const url = String(input);
      if (url.endsWith("/internal/tenants")) {
        round += 1;
        return response(
          round === 1
            ? { tenants: [
                { slug: "old", issuer: "https://issuer/old" },
                { slug: "keep", issuer: "https://issuer/keep" },
              ] }
            : { tenants: [
                { slug: "keep", issuer: "https://issuer/keep" },
                { slug: "new", issuer: "https://issuer/new" },
              ] },
        );
      }
      if (url.endsWith("/old/jwks")) return response({ keys: [{ kid: "old" }] });
      if (url.endsWith("/keep/jwks")) return response({ keys: [{ kid: "keep" }] });
      if (url.endsWith("/new/jwks")) return response({ keys: [{ kid: "new" }] });
      return new Response("not found", { status: 404 });
    };
    globalThis.fetch = fakeFetch as typeof globalThis.fetch;

    const syncer = createJwksSyncer({
      serverUrl: "https://server",
      internalSecret: "secret",
      refreshSecs: 60,
      verifier,
      slot,
      logger: silentLogger,
    });

    expect(await syncer.syncOnce()).toBe(true);
    verifier.throwOnRemove = true;
    expect(await syncer.syncOnce()).toBe(true);
    expect(verifier.removed).toEqual(["https://issuer/old"]);
    expect([...syncer.issuers]).toEqual(["https://issuer/keep", "https://issuer/new"]);
  });
});
